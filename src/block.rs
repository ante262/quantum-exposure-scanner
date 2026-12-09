//! Raw block parser that checks the merkle root, so a parsing mistake
//! can never silently skip or misread a transaction.

use crate::hash::{sha256, sha256d};
use anyhow::{bail, ensure, Context, Result};
use sha2::{Digest, Sha256};

pub struct TxIn<'a> {
    pub script_sig: &'a [u8],
    /// Empty for legacy inputs.
    pub witness: &'a [&'a [u8]],
}

pub struct TxOut<'a> {
    pub value: u64,
    pub script: &'a [u8],
}

pub struct BlockInfo {
    /// Internal byte order.
    pub hash: [u8; 32],
}

/// Header timestamp (Unix seconds) of a raw block.
pub fn block_time(raw: &[u8]) -> Result<u32> {
    ensure!(raw.len() >= 80, "block shorter than its header");
    Ok(u32::from_le_bytes(raw[68..72].try_into()?))
}

/// Per transaction, the (value, scriptPubKey) of each output it spends.
pub type SpentTxOuts<'a> = Vec<Vec<(u64, &'a [u8])>>;

pub trait Visitor {
    /// Called once per transaction in block order. `inputs` is empty for the coinbase.
    fn tx(&mut self, index: usize, inputs: &[TxIn], outputs: &[TxOut]) -> Result<()>;
}

struct Cursor<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).context("length overflow")?;
        ensure!(
            end <= self.b.len(),
            "unexpected end of block at {}",
            self.pos
        );
        let s = &self.b[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn compact(&mut self) -> Result<usize> {
        let n = match self.u8()? {
            0xfd => u16::from_le_bytes(self.take(2)?.try_into()?) as u64,
            0xfe => u32::from_le_bytes(self.take(4)?.try_into()?) as u64,
            0xff => u64::from_le_bytes(self.take(8)?.try_into()?),
            n => n as u64,
        };
        // Nothing in a 4 MB block can be longer than the block itself.
        ensure!(n <= self.b.len() as u64, "implausible length {n}");
        Ok(n as usize)
    }

    fn var_bytes(&mut self) -> Result<&'a [u8]> {
        let n = self.compact()?;
        self.take(n)
    }
}

/// Parses `raw`, feeds every transaction to `v` and verifies the merkle root.
pub fn scan_block(raw: &[u8], v: &mut impl Visitor) -> Result<BlockInfo> {
    let mut c = Cursor { b: raw, pos: 0 };
    let header = c.take(80)?;
    let hash = sha256d(header);
    let merkle_root: [u8; 32] = header[36..68].try_into()?;

    let tx_count = c.compact()?;
    ensure!(tx_count > 0, "block without transactions");
    let mut txids = Vec::with_capacity(tx_count);
    let mut script_sigs: Vec<&[u8]> = Vec::new();
    let mut outputs: Vec<TxOut> = Vec::new();
    let mut witness_items: Vec<&[u8]> = Vec::new();
    let mut witness_ranges: Vec<(usize, usize)> = Vec::new();

    for tx_index in 0..tx_count {
        let version = c.take(4)?;
        let segwit = c.b.get(c.pos..c.pos + 2) == Some(&[0x00, 0x01]);
        if segwit {
            c.pos += 2;
        }
        let io_start = c.pos;

        script_sigs.clear();
        let n_in = c.compact()?;
        for _ in 0..n_in {
            c.take(36)?; // prevout
            script_sigs.push(c.var_bytes()?);
            c.take(4)?; // sequence
        }
        outputs.clear();
        let n_out = c.compact()?;
        for _ in 0..n_out {
            let value = u64::from_le_bytes(c.take(8)?.try_into()?);
            outputs.push(TxOut {
                value,
                script: c.var_bytes()?,
            });
        }
        let io_end = c.pos;

        witness_items.clear();
        witness_ranges.clear();
        if segwit {
            for _ in 0..n_in {
                let start = witness_items.len();
                for _ in 0..c.compact()? {
                    witness_items.push(c.var_bytes()?);
                }
                witness_ranges.push((start, witness_items.len()));
            }
        }
        let locktime = c.take(4)?;

        let inputs: Vec<TxIn> = if tx_index == 0 {
            Vec::new()
        } else {
            script_sigs
                .iter()
                .enumerate()
                .map(|(i, sig)| TxIn {
                    script_sig: sig,
                    witness: match witness_ranges.get(i) {
                        Some(&(a, b)) => &witness_items[a..b],
                        None => &[],
                    },
                })
                .collect()
        };
        v.tx(tx_index, &inputs, &outputs)
            .with_context(|| format!("transaction #{tx_index}"))?;

        let mut h = Sha256::new();
        h.update(version);
        h.update(&raw[io_start..io_end]);
        h.update(locktime);
        txids.push(sha256(&h.finalize()));
    }
    ensure!(
        c.pos == raw.len(),
        "{} trailing bytes after last transaction",
        raw.len() - c.pos
    );

    if merkle(txids) != merkle_root {
        bail!("merkle root mismatch (parser bug or corrupt block)");
    }
    Ok(BlockInfo { hash })
}

/// Outputs spent by each transaction of a block, as served by
/// `/rest/spenttxouts/<hash>.bin`: per transaction (coinbase included, with
/// no entries), a list of (value, scriptPubKey).
pub fn parse_spent_txouts(raw: &[u8]) -> Result<SpentTxOuts<'_>> {
    let mut c = Cursor { b: raw, pos: 0 };
    let n_tx = c.compact()?;
    let mut out = Vec::with_capacity(n_tx);
    for _ in 0..n_tx {
        let n = c.compact()?;
        let mut v = Vec::with_capacity(n);
        for _ in 0..n {
            let value = u64::from_le_bytes(c.take(8)?.try_into()?);
            v.push((value, c.var_bytes()?));
        }
        out.push(v);
    }
    ensure!(c.pos == raw.len(), "trailing bytes in spent outputs");
    Ok(out)
}

fn merkle(mut level: Vec<[u8; 32]>) -> [u8; 32] {
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            level.push(*level.last().unwrap());
        }
        level = level
            .chunks(2)
            .map(|p| {
                let mut buf = [0u8; 64];
                buf[..32].copy_from_slice(&p[0]);
                buf[32..].copy_from_slice(&p[1]);
                sha256d(&buf)
            })
            .collect();
    }
    level[0]
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::hash::to_display_hex;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    pub const GENESIS: &str = concat!(
        "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd",
        "7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c",
        "0101000000010000000000000000000000000000000000000000000000000000000000000000ffff",
        "ffff4d04ffff001d0104455468652054696d65732030332f4a616e2f32303039204368616e63656c",
        "6c6f72206f6e206272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73",
        "ffffffff0100f2052a01000000434104678afdb0fe5548271967f1a67130b7105cd6a828e03909a6",
        "7962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f",
        "ac00000000"
    );

    #[derive(Default)]
    struct Collect {
        inputs: Vec<(Vec<u8>, Vec<Vec<u8>>)>,
        outputs: Vec<(u64, Vec<u8>)>,
    }

    impl Visitor for Collect {
        fn tx(&mut self, _: usize, inputs: &[TxIn], outputs: &[TxOut]) -> Result<()> {
            for i in inputs {
                let w = i.witness.iter().map(|x| x.to_vec()).collect();
                self.inputs.push((i.script_sig.to_vec(), w));
            }
            for o in outputs {
                self.outputs.push((o.value, o.script.to_vec()));
            }
            Ok(())
        }
    }

    #[test]
    fn genesis_block() {
        let raw = hex(GENESIS);
        let mut v = Collect::default();
        let info = scan_block(&raw, &mut v).unwrap();
        assert_eq!(block_time(&raw).unwrap(), 1231006505);
        assert_eq!(
            to_display_hex(&info.hash),
            "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
        );
        assert!(v.inputs.is_empty(), "coinbase input must be skipped");
        assert_eq!(v.outputs.len(), 1);
        assert_eq!(v.outputs[0].0, 5_000_000_000);
        assert_eq!(v.outputs[0].1.len(), 67);
    }

    #[test]
    fn corrupted_block_is_rejected() {
        let mut raw = hex(GENESIS);
        let last = raw.len() - 10;
        raw[last] ^= 1; // flip a bit inside the output pubkey
        assert!(scan_block(&raw, &mut Collect::default()).is_err());
        let mut raw = hex(GENESIS);
        raw.push(0);
        assert!(scan_block(&raw, &mut Collect::default()).is_err());
    }

    /// Builds a block from serialized transactions with a correct merkle root.
    pub fn make_block(txs: &[Vec<u8>], txids: Vec<[u8; 32]>) -> Vec<u8> {
        let mut b = vec![0u8; 80];
        b[36..68].copy_from_slice(&merkle(txids));
        b.push(txs.len() as u8);
        for t in txs {
            b.extend(t);
        }
        b
    }

    fn legacy_tx(script_sig: &[u8], outputs: &[&[u8]]) -> Vec<u8> {
        let mut t = vec![1, 0, 0, 0, 1];
        t.extend([0x11; 36]);
        t.push(script_sig.len() as u8);
        t.extend(script_sig);
        t.extend([0xff; 4]);
        t.push(outputs.len() as u8);
        for o in outputs {
            t.extend([0; 8]);
            t.push(o.len() as u8);
            t.extend(*o);
        }
        t.extend([0; 4]);
        t
    }

    /// Same transaction in segwit form: marker, flag and one witness stack.
    fn to_segwit(legacy: &[u8], witness: &[&[u8]]) -> Vec<u8> {
        let mut t = legacy[..4].to_vec();
        t.extend([0, 1]);
        t.extend(&legacy[4..legacy.len() - 4]);
        t.push(witness.len() as u8);
        for w in witness {
            t.push(w.len() as u8);
            t.extend(*w);
        }
        t.extend(&legacy[legacy.len() - 4..]);
        t
    }

    #[test]
    fn segwit_txid_excludes_witness() {
        let coinbase = legacy_tx(&[1, 2], &[&[0x51]]);
        let spend = legacy_tx(&[], &[&[0x00, 0x01, 0x02]]);
        let pk = [0x02; 33];
        let spend_sw = to_segwit(&spend, &[&[0x30; 71], &pk]);
        let txids = vec![sha256d(&coinbase), sha256d(&spend)];
        let raw = make_block(&[coinbase, spend_sw], txids);

        let mut v = Collect::default();
        scan_block(&raw, &mut v).unwrap();
        assert_eq!(v.inputs.len(), 1);
        assert_eq!(v.inputs[0].1.len(), 2);
        assert_eq!(v.inputs[0].1[1], pk.to_vec());
        assert_eq!(v.outputs.len(), 2);
    }

    #[test]
    fn spent_txouts_format() {
        // Captured from a mainnet node: coinbase (no entries), then one tx
        // spending 0.51458723 BTC from a P2SH output.
        let mut raw = vec![0x02, 0x00, 0x01];
        raw.extend(51_458_723u64.to_le_bytes());
        raw.push(23);
        raw.extend([0xa9, 0x14]);
        raw.extend([0x31; 20]);
        raw.push(0x87);
        let s = parse_spent_txouts(&raw).unwrap();
        assert_eq!(s.len(), 2);
        assert!(s[0].is_empty());
        assert_eq!(s[1][0].0, 51_458_723);
        assert_eq!(s[1][0].1.len(), 23);
        raw.push(0);
        assert!(parse_spent_txouts(&raw).is_err());
    }

    #[test]
    fn merkle_odd_count_duplicates_last() {
        let a = [1u8; 32];
        let b = [2u8; 32];
        let c = [3u8; 32];
        let ab = merkle(vec![a, b]);
        let cc = merkle(vec![c, c]);
        assert_eq!(merkle(vec![a, b, c]), merkle(vec![ab, cc]));
    }
}
