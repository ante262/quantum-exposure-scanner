//! Streaming reader for Bitcoin Core's `dumptxoutset` UTXO snapshot.
//!
//! Format (Bitcoin Core 28+, `node/utxo_snapshot.h` and `rpc/blockchain.cpp`):
//!   magic "utxo\xff" | version u16 | network magic [4] | base block hash [32] | coin count u64
//!   then, grouped by txid:  txid [32] | CompactSize n | n x (CompactSize vout | Coin)
//! Older releases wrote no magic and one outpoint (txid [32] | vout u32) per coin.
//!
//! Coin = VARINT(height * 2 + coinbase) | VARINT(compressed amount) | compressed script

use crate::classify::{classify_script, hash_target, prefix, ScriptType, Space, Target};
use crate::encoding::*;
use anyhow::{bail, Context, Result};
use std::io::Read;

const MAGIC: [u8; 5] = *b"utxo\xff";
const SPECIAL_SCRIPTS: u64 = 6;
const MAX_SCRIPT_SIZE: u64 = 10_000;

#[derive(Debug, Clone)]
pub struct Header {
    pub version: Option<u16>,
    pub network: Option<&'static str>,
    /// Block hash in display (reversed) byte order.
    pub base_block_hash: String,
    pub coin_count: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Coin {
    pub height: u32,
    pub coinbase: bool,
    pub amount: u64,
    pub script_type: ScriptType,
    /// Set for hashed outputs (P2PKH, P2WPKH, P2SH, P2WSH).
    pub target: Option<Target>,
}

pub struct SnapshotReader<R: Read> {
    r: R,
    pub header: Header,
    legacy: bool,
    remaining_in_group: u64,
    read: u64,
    script_buf: Vec<u8>,
}

fn network_name(magic: [u8; 4]) -> &'static str {
    match magic {
        [0xf9, 0xbe, 0xb4, 0xd9] => "mainnet",
        [0x0b, 0x11, 0x09, 0x07] => "testnet3",
        [0x1c, 0x16, 0x3f, 0x28] => "testnet4",
        [0x0a, 0x03, 0xcf, 0x40] => "signet",
        [0xfa, 0xbf, 0xb5, 0xda] => "regtest",
        _ => "unknown",
    }
}

fn hash_hex(mut h: [u8; 32]) -> String {
    h.reverse();
    h.iter().map(|b| format!("{b:02x}")).collect()
}

impl<R: Read> SnapshotReader<R> {
    pub fn new(mut r: R) -> Result<Self> {
        let first: [u8; 5] = read_array(&mut r).context("reading snapshot header")?;
        let (version, network, base, legacy) = if first == MAGIC {
            let version = read_u16_le(&mut r)?;
            let net = network_name(read_array(&mut r)?);
            let base: [u8; 32] = read_array(&mut r)?;
            (Some(version), Some(net), base, false)
        } else {
            // Legacy: the 5 bytes already read are the start of the block hash.
            let mut base = [0u8; 32];
            base[..5].copy_from_slice(&first);
            r.read_exact(&mut base[5..])?;
            (None, None, base, true)
        };
        let coin_count = read_u64_le(&mut r)?;
        Ok(Self {
            r,
            header: Header {
                version,
                network,
                base_block_hash: hash_hex(base),
                coin_count,
            },
            legacy,
            remaining_in_group: 0,
            read: 0,
            script_buf: Vec::with_capacity(128),
        })
    }

    /// Returns the next coin, or `None` after `coin_count` coins.
    pub fn next_coin(&mut self) -> Result<Option<Coin>> {
        if self.read == self.header.coin_count {
            return Ok(None);
        }
        if self.legacy {
            let _txid: [u8; 32] = read_array(&mut self.r)?;
            let _vout = read_u32_le(&mut self.r)?;
        } else {
            if self.remaining_in_group == 0 {
                let _txid: [u8; 32] = read_array(&mut self.r)?;
                self.remaining_in_group = read_compact_size(&mut self.r)?;
                if self.remaining_in_group == 0 {
                    bail!("empty txid group after {} coins", self.read);
                }
            }
            let _vout = read_compact_size(&mut self.r)?;
            self.remaining_in_group -= 1;
        }
        let coin = self
            .read_coin()
            .with_context(|| format!("decoding coin #{}", self.read))?;
        self.read += 1;
        Ok(Some(coin))
    }

    fn read_coin(&mut self) -> Result<Coin> {
        let code = read_varint(&mut self.r)?;
        let amount = decompress_amount(read_varint(&mut self.r)?);
        let (script_type, target) = self.read_compressed_script()?;
        Ok(Coin {
            height: u32::try_from(code >> 1).context("height overflow")?,
            coinbase: code & 1 == 1,
            amount,
            script_type,
            target,
        })
    }

    /// Classifies a script stored with Core's `ScriptCompression` without
    /// rebuilding the special forms.
    fn read_compressed_script(&mut self) -> Result<(ScriptType, Option<Target>)> {
        let n = read_varint(&mut self.r)?;
        Ok(match n {
            0 | 1 => {
                let hash: [u8; 20] = read_array(&mut self.r)?;
                let (t, space) = if n == 0 {
                    (ScriptType::P2pkh, Space::KeyHash)
                } else {
                    (ScriptType::P2sh, Space::ScriptHash)
                };
                let target = Target {
                    space,
                    prefix: prefix(&hash),
                };
                (t, Some(target))
            }
            2 | 3 => (self.skip::<32>(ScriptType::P2pkCompressed)?, None),
            4 | 5 => (self.skip::<32>(ScriptType::P2pkUncompressed)?, None),
            _ => {
                let len = n - SPECIAL_SCRIPTS;
                if len > MAX_SCRIPT_SIZE {
                    // Core stores oversized scripts as unspendable OP_RETURN.
                    std::io::copy(&mut (&mut self.r).take(len), &mut std::io::sink())?;
                    return Ok((ScriptType::OpReturn, None));
                }
                self.script_buf.resize(len as usize, 0);
                self.r.read_exact(&mut self.script_buf)?;
                let t = classify_script(&self.script_buf);
                (t, hash_target(t, &self.script_buf))
            }
        })
    }

    fn skip<const N: usize>(&mut self, t: ScriptType) -> Result<ScriptType> {
        let _: [u8; N] = read_array(&mut self.r)?;
        Ok(t)
    }

    pub fn coins_read(&self) -> u64 {
        self.read
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::tests::{compress_amount, write_compact_size, write_varint};

    fn coin_bytes(out: &mut Vec<u8>, height: u64, coinbase: bool, amount: u64, script: &[u8]) {
        write_varint(out, height * 2 + coinbase as u64);
        write_varint(out, compress_amount(amount));
        out.extend_from_slice(script);
    }

    fn raw_script(script: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        write_varint(&mut v, script.len() as u64 + SPECIAL_SCRIPTS);
        v.extend_from_slice(script);
        v
    }

    fn p2tr() -> Vec<u8> {
        let mut s = vec![0x51, 32];
        s.extend([7u8; 32]);
        raw_script(&s)
    }

    fn special(kind: u8, len: usize) -> Vec<u8> {
        let mut v = vec![kind];
        v.extend(std::iter::repeat_n(0xab, len));
        v
    }

    #[test]
    fn reads_current_format() {
        let mut f = MAGIC.to_vec();
        f.extend(2u16.to_le_bytes());
        f.extend([0xf9, 0xbe, 0xb4, 0xd9]);
        let mut base = [0u8; 32];
        base[0] = 0x01;
        f.extend(base);
        f.extend(3u64.to_le_bytes());
        // tx A: two coins
        f.extend([0xaa; 32]);
        write_compact_size(&mut f, 2);
        write_compact_size(&mut f, 0);
        coin_bytes(&mut f, 9, true, 5_000_000_000, &special(2, 32));
        write_compact_size(&mut f, 300);
        coin_bytes(&mut f, 840_000, false, 12_345, &p2tr());
        // tx B: one coin
        f.extend([0xbb; 32]);
        write_compact_size(&mut f, 1);
        write_compact_size(&mut f, 1);
        coin_bytes(&mut f, 700_000, false, 546, &special(0, 20));

        let mut r = SnapshotReader::new(f.as_slice()).unwrap();
        assert_eq!(r.header.network, Some("mainnet"));
        assert_eq!(r.header.version, Some(2));
        assert!(r.header.base_block_hash.ends_with("01"));

        let c = r.next_coin().unwrap().unwrap();
        assert_eq!(
            (c.height, c.coinbase, c.amount, c.script_type),
            (9, true, 5_000_000_000, ScriptType::P2pkCompressed)
        );
        let c = r.next_coin().unwrap().unwrap();
        assert_eq!(
            (c.height, c.amount, c.script_type),
            (840_000, 12_345, ScriptType::P2tr)
        );
        let c = r.next_coin().unwrap().unwrap();
        assert_eq!((c.amount, c.script_type), (546, ScriptType::P2pkh));
        assert_eq!(
            c.target,
            Some(Target {
                space: Space::KeyHash,
                prefix: u64::from_le_bytes([0xab; 8])
            })
        );
        assert!(r.next_coin().unwrap().is_none());
    }

    #[test]
    fn reads_legacy_format() {
        let mut f = vec![0x5a; 32];
        f.extend(1u64.to_le_bytes());
        f.extend([0xcc; 32]);
        f.extend(0u32.to_le_bytes());
        coin_bytes(&mut f, 100, false, 1_000, &special(4, 32));

        let mut r = SnapshotReader::new(f.as_slice()).unwrap();
        assert_eq!(r.header.version, None);
        let c = r.next_coin().unwrap().unwrap();
        assert_eq!(c.script_type, ScriptType::P2pkUncompressed);
        assert!(r.next_coin().unwrap().is_none());
    }

    #[test]
    fn truncated_file_errors() {
        let mut f = MAGIC.to_vec();
        f.extend(2u16.to_le_bytes());
        f.extend([0xf9, 0xbe, 0xb4, 0xd9]);
        f.extend([0u8; 32]);
        f.extend(1u64.to_le_bytes());
        f.extend([0xaa; 32]);
        let mut r = SnapshotReader::new(f.as_slice()).unwrap();
        assert!(r.next_coin().is_err());
    }
}
