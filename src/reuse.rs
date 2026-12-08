//! Phase 2: walks every block up to the snapshot height while the node
//! syncs and marks hashed UTXOs whose public key or script was revealed.

use crate::block::{scan_block, Visitor};
use crate::classify::{classify_script, prefix, ScriptType, Space};
use crate::hash::{hash160, sha256, to_display_hex};
use crate::node::{Fetch, Node};
use crate::report::Report;
use crate::script::{is_pubkey, pushes};
use crate::snapshot::{Header, SnapshotReader};
use crate::targets::Targets;
use anyhow::{bail, Context, Result};
use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Pause the node's network when the next block to read is this close to
/// being pruned, and resume once we are this close to the node's tip.
const PAUSE_MARGIN: u32 = 2_000;
const RESUME_GAP: u32 = 100;
const SAVE_EVERY: Duration = Duration::from_secs(60);

pub struct Reveal<'a>(pub &'a mut Targets);

impl Reveal<'_> {
    fn key(&mut self, pubkey: &[u8]) {
        self.0.reveal(Space::KeyHash, prefix(&hash160(pubkey)));
    }

    fn keys_in(&mut self, script: &[u8]) {
        for p in pushes(script).filter(|p| is_pubkey(p)) {
            self.key(p);
        }
    }
}

impl Visitor for Reveal<'_> {
    fn input(&mut self, script_sig: &[u8], witness: &[&[u8]]) {
        // Legacy spends push the pubkey (P2PKH) or the redeem script (P2SH)
        // last. We do not know the spent output's type, so we record every
        // interpretation; extra hashes cannot match unrelated targets.
        self.keys_in(script_sig);
        if let Some(last) = pushes(script_sig).last() {
            self.0.reveal(Space::ScriptHash, prefix(&hash160(last)));
            self.keys_in(last);
        }
        for item in witness.iter().filter(|w| is_pubkey(w)) {
            self.key(item);
        }
        if let Some(last) = witness.last() {
            self.0
                .reveal(Space::WitnessScriptHash, prefix(&sha256(last)));
            self.keys_in(last);
        }
    }

    fn output(&mut self, script: &[u8]) {
        // P2PK and bare multisig outputs show keys that may also back a P2PKH/P2WPKH address.
        if matches!(
            classify_script(script),
            ScriptType::P2pkCompressed | ScriptType::P2pkUncompressed | ScriptType::BareMultisig
        ) {
            self.keys_in(script);
        }
    }
}

struct Loaded {
    targets: Targets,
    header: Header,
    tip_height: u32,
}

fn open_snapshot(path: &Path) -> Result<SnapshotReader<BufReader<File>>> {
    let f = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    SnapshotReader::new(BufReader::with_capacity(1 << 22, f))
}

fn load_targets(path: &Path) -> Result<Loaded> {
    let mut r = open_snapshot(path)?;
    eprintln!("Loading hashed outputs from {} ...", path.display());
    let mut targets = Targets::default();
    let mut tip_height = 0;
    while let Some(c) = r.next_coin()? {
        tip_height = tip_height.max(c.height);
        if let Some(t) = c.target {
            targets.push(t);
        }
    }
    targets.finish();
    eprintln!(
        "  watching {} key hashes, {} script hashes, {} witness script hashes; snapshot height {}",
        targets.len(Space::KeyHash),
        targets.len(Space::ScriptHash),
        targets.len(Space::WitnessScriptHash),
        tip_height
    );
    Ok(Loaded {
        targets,
        header: r.header.clone(),
        tip_height,
    })
}

/// Re-enables the node's network if we paused it, even on error.
struct NetGuard<'a> {
    node: &'a Node,
    paused: bool,
}

impl NetGuard<'_> {
    fn set_paused(&mut self, paused: bool) -> Result<()> {
        if self.paused != paused {
            self.node.set_network_active(!paused)?;
            self.paused = paused;
            eprintln!(
                "  {} node network",
                if paused { "paused" } else { "resumed" }
            );
        }
        Ok(())
    }
}

impl Drop for NetGuard<'_> {
    fn drop(&mut self) {
        if self.paused {
            if let Err(e) = self.node.set_network_active(true) {
                eprintln!(
                    "WARNING: could not resume node network ({e:#}); run `bitcoin-cli setnetworkactive true`"
                );
            }
        }
    }
}

/// Hash and raw bytes of the active-chain block at `height`, or `None` if
/// the node does not have it (yet, or any more).
fn fetch_block(node: &Node, height: u32) -> Result<Option<([u8; 32], Vec<u8>)>> {
    let Fetch::Ok(hash) = node.block_hash(height)? else {
        return Ok(None);
    };
    Ok(match node.block(&to_display_hex(&hash))? {
        Fetch::Ok(raw) => Some((hash, raw)),
        Fetch::NotFound => None,
    })
}

fn is_connection_error(e: &anyhow::Error) -> bool {
    e.chain()
        .any(|c| c.downcast_ref::<std::io::Error>().is_some())
}

pub fn run(snapshot: &Path, state: &Path, node: &Node, json: Option<&Path>) -> Result<()> {
    let Loaded {
        mut targets,
        header,
        tip_height,
    } = load_targets(snapshot)?;
    let base = header.base_block_hash.clone();

    let mut height = if state.exists() {
        let h = targets.load_state(state, &base)?;
        eprintln!(
            "Resuming at block {h} ({} targets revealed so far)",
            targets.hits
        );
        h
    } else {
        0
    };

    if height <= tip_height {
        scan(node, &mut targets, &mut height, tip_height, &base, state)?;
    }

    // Second pass over the snapshot to total up amounts.
    let mut r = open_snapshot(snapshot)?;
    let mut report = Report::new(&r.header);
    report.history_scanned = true;
    while let Some(c) = r.next_coin()? {
        let reused = c.target.is_some_and(|t| targets.is_revealed(t));
        report.add(&c, reused);
    }
    report.print();
    if let Some(out) = json {
        std::fs::write(out, serde_json::to_string_pretty(&report)?)
            .with_context(|| format!("writing {}", out.display()))?;
        eprintln!("\nJSON written to {}", out.display());
    }
    Ok(())
}

fn scan(
    node: &Node,
    targets: &mut Targets,
    height: &mut u32,
    tip_height: u32,
    base: &str,
    state: &Path,
) -> Result<()> {
    let mut net = NetGuard {
        node,
        paused: false,
    };
    let start = Instant::now();
    let start_height = *height;
    let mut last_save = Instant::now();
    let mut last_log = Instant::now()
        .checked_sub(Duration::from_secs(3600))
        .unwrap_or_else(Instant::now);

    let stop = Arc::new(AtomicBool::new(false));
    {
        let stop = stop.clone();
        ctrlc::set_handler(move || stop.store(true, Ordering::Relaxed))?;
    }
    let mut waiting = false;

    while *height <= tip_height {
        if stop.load(Ordering::Relaxed) {
            targets.save_state(state, base, *height)?;
            eprintln!(
                "Stopped at block {height}; progress saved. Run the same command to continue."
            );
            return Ok(());
        }
        let info = match node.chain_info() {
            Ok(i) => {
                waiting = false;
                i
            }
            Err(e) if is_connection_error(&e) => {
                if !waiting {
                    targets.save_state(state, base, *height)?;
                    eprintln!("  waiting for bitcoind ({e:#}); progress saved");
                    waiting = true;
                }
                std::thread::sleep(Duration::from_secs(5));
                continue;
            }
            Err(e) => return Err(e),
        };
        if let Some(p) = info.pruneheight {
            if p > *height {
                targets.save_state(state, base, *height)?;
                bail!(
                    "block {height} was pruned before it could be read (node prune height {p}). \
                     Restart the sync with `bitcoind -reindex` and delete {}",
                    state.display()
                );
            }
            net.set_paused(*height < p + PAUSE_MARGIN && info.blocks > *height + RESUME_GAP)?;
        }
        if info.blocks < *height {
            net.set_paused(false)?;
            std::thread::sleep(Duration::from_secs(2));
            continue;
        }

        // Process everything the node has validated so far.
        while *height <= info.blocks.min(tip_height) && !stop.load(Ordering::Relaxed) {
            let (hash, raw) = match fetch_block(node, *height) {
                Ok(Some(x)) => x,
                // Reorg or block pruned (caught by the check above): re-check chain info.
                Ok(None) => {
                    std::thread::sleep(Duration::from_secs(1));
                    break;
                }
                // Node stopped: the outer loop waits for it.
                Err(e) if is_connection_error(&e) => break,
                Err(e) => return Err(e),
            };
            let hex = to_display_hex(&hash);
            let got = scan_block(&raw, &mut Reveal(targets))
                .with_context(|| format!("block {height} ({hex})"))?;
            if got != hash {
                bail!(
                    "block {height}: node returned block {} instead of {hex}",
                    to_display_hex(&got)
                );
            }
            if *height == tip_height && hex != base {
                bail!("block {height} is {hex}, but the snapshot was taken at {base}; is this the same chain?");
            }
            *height += 1;

            if last_save.elapsed() > SAVE_EVERY {
                targets.save_state(state, base, *height)?;
                last_save = Instant::now();
            }
            if last_log.elapsed() > Duration::from_secs(30) {
                let rate = (*height - start_height) as f64 / start.elapsed().as_secs_f64();
                eprintln!(
                    "  block {}/{} ({:.1}%), node at {}, {:.0} blocks/s, {} revealed",
                    height,
                    tip_height,
                    *height as f64 * 100.0 / tip_height.max(1) as f64,
                    info.blocks,
                    rate,
                    targets.hits
                );
                last_log = Instant::now();
            }
            // Re-check pruning margin regularly while catching up.
            if (*height - start_height).is_multiple_of(500) {
                break;
            }
        }
    }
    targets.save_state(state, base, *height)?;
    eprintln!(
        "History scan done: {} hashed targets revealed, {:.1?}",
        targets.hits,
        start.elapsed()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::tests::GENESIS;
    use crate::classify::Target;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    fn genesis_raw() -> Vec<u8> {
        (0..GENESIS.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&GENESIS[i..i + 2], 16).unwrap())
            .collect()
    }

    const GENESIS_H160: [u8; 20] = [
        0x62, 0xe9, 0x07, 0xb1, 0x5c, 0xbf, 0x27, 0xd5, 0x42, 0x53, 0x99, 0xeb, 0xf6, 0xf0, 0xfb,
        0x50, 0xeb, 0xb8, 0x8f, 0x18,
    ];

    /// Fake bitcoind REST server for a chain that consists of the genesis block.
    fn fake_node() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let raw = genesis_raw();
        let hash = crate::hash::sha256d(&raw[..80]);
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let mut c = conn.unwrap();
                let mut req = Vec::new();
                let mut buf = [0u8; 1024];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = c.read(&mut buf).unwrap();
                    req.extend_from_slice(&buf[..n]);
                }
                let path = String::from_utf8_lossy(&req)
                    .split_whitespace()
                    .nth(1)
                    .unwrap()
                    .to_string();
                let (status, body): (&str, Vec<u8>) = match path.as_str() {
                    "/rest/chaininfo.json" => ("200 OK", br#"{"blocks":0}"#.to_vec()),
                    "/rest/blockhashbyheight/0.bin" => ("200 OK", hash.to_vec()),
                    p if p == format!("/rest/block/{}.bin", to_display_hex(&hash)) => {
                        ("200 OK", raw.clone())
                    }
                    _ => ("404 Not Found", b"not found".to_vec()),
                };
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                c.write_all(head.as_bytes()).unwrap();
                c.write_all(&body).unwrap();
            }
        });
        addr
    }

    #[test]
    fn end_to_end_against_fake_node() {
        let dir = std::env::temp_dir().join(format!("qscan-e2e-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        // Snapshot at the genesis block with one coin paying to Satoshi's P2PKH.
        let mut hash = crate::hash::sha256d(&genesis_raw()[..80]);
        let mut f = b"utxo\xff".to_vec();
        f.extend(2u16.to_le_bytes());
        f.extend([0xf9, 0xbe, 0xb4, 0xd9]);
        f.extend(hash);
        f.extend(1u64.to_le_bytes());
        f.extend([0xaa; 32]); // txid
        f.extend([1, 0]); // one coin, vout 0
        f.extend([0x00, 0x32, 0x00]); // height 0, 50 BTC, P2PKH
        f.extend(GENESIS_H160);
        let snapshot = dir.join("utxo.dat");
        std::fs::write(&snapshot, f).unwrap();
        hash.reverse();

        let node = Node::new(fake_node(), dir.clone());
        let json = dir.join("report.json");
        let state = dir.join("state.bin");
        run(&snapshot, &state, &node, Some(&json)).unwrap();

        let report: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&json).unwrap()).unwrap();
        assert_eq!(
            report["by_exposure"]["ExposedByReuse"]["sats"],
            5_000_000_000u64
        );
        assert_eq!(report["history_scanned"], true);
        assert!(state.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn genesis_reveals_satoshi_key_hash() {
        let raw: Vec<u8> = (0..GENESIS.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&GENESIS[i..i + 2], 16).unwrap())
            .collect();
        // P2PKH of the genesis pubkey (address 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa).
        let h160 = [
            0x62, 0xe9, 0x07, 0xb1, 0x5c, 0xbf, 0x27, 0xd5, 0x42, 0x53, 0x99, 0xeb, 0xf6, 0xf0,
            0xfb, 0x50, 0xeb, 0xb8, 0x8f, 0x18,
        ];
        let target = Target {
            space: Space::KeyHash,
            prefix: prefix(&h160),
        };
        let mut ts = Targets::default();
        ts.push(target);
        ts.finish();
        scan_block(&raw, &mut Reveal(&mut ts)).unwrap();
        assert!(ts.is_revealed(target));
    }

    #[test]
    fn spends_reveal_each_kind() {
        let pk = [0x03u8; 33];
        let redeem = [
            0x00u8, 0x14, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9,
        ];
        let wscript = {
            let mut s = vec![0x51, 33];
            s.extend([0x02u8; 33]);
            s.extend([0x51, 0xae]);
            s
        };
        let targets = [
            Target {
                space: Space::KeyHash,
                prefix: prefix(&hash160(&pk)),
            },
            Target {
                space: Space::ScriptHash,
                prefix: prefix(&hash160(&redeem)),
            },
            Target {
                space: Space::WitnessScriptHash,
                prefix: prefix(&sha256(&wscript)),
            },
            Target {
                space: Space::KeyHash,
                prefix: prefix(&hash160(&[0x02u8; 33])),
            },
        ];
        let mut ts = Targets::default();
        for t in targets {
            ts.push(t);
        }
        ts.push(Target {
            space: Space::KeyHash,
            prefix: 12345,
        });
        ts.finish();

        let mut v = Reveal(&mut ts);
        // P2SH-P2WPKH: scriptSig pushes the redeem script, witness has the key.
        let mut sig = vec![redeem.len() as u8];
        sig.extend(redeem);
        v.input(&sig, &[&[0x30; 72], &pk]);
        // P2WSH multisig: last witness item is the script.
        v.input(&[], &[&[], &[0x30; 72], &wscript]);

        for t in targets {
            assert!(ts.is_revealed(t), "{t:?}");
        }
        assert_eq!(ts.hits, 4);
    }
}
