//! Phase 2: walks every block up to the snapshot height while the node
//! syncs. Marks hashed UTXOs whose key or script was revealed, and keeps the
//! month-by-month exposure accounting in `History`.

use crate::block::{
    block_time, parse_spent_txouts, scan_block, BlockInfo, SpentTxOuts, TxIn, TxOut, Visitor,
};
use crate::classify::{classify_script, hash_target, prefix, Exposure, Space, Target, SPACES};
use crate::hash::{hash160, to_display_hex};
use crate::history::{History, Month};
use crate::node::{Fetch, Node};
use crate::report::Report;
use crate::script::{is_pubkey, pushes};
use crate::snapshot::{Header, SnapshotReader};
use crate::targets::Targets;
use anyhow::{bail, ensure, Context, Result};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The node and the scanner take turns: while the node validates it holds
/// its chain lock, and a REST request can wait for minutes. So the scanner
/// reads only while the node is idle. The node runs until it is MAX_AHEAD
/// blocks ahead (this also bounds the disk used by unread blocks), then its
/// network is paused; once it has finished validating, the scanner catches
/// up to RESUME_AT blocks behind it and resumes the network.
const MAX_AHEAD: u32 = 20_000;
const RESUME_AT: u32 = 200;
/// The node counts as idle when its height has not changed for this long.
const NODE_IDLE: Duration = Duration::from_secs(5);
/// The state holds gigabytes, so it is not saved too often.
const SAVE_EVERY: Duration = Duration::from_secs(20 * 60);
const STATE_MAGIC: &[u8; 8] = b"qscanst2";
const SATS_PER_BTC: f64 = 100_000_000.0;

pub struct Scanner {
    pub targets: Targets,
    pub history: History,
    pub inputs: u64,
    pub outputs: u64,
    /// Time spent per phase since the last progress line:
    /// fetch, spends, target reveals, history reveals, new outputs.
    pub prof: [Duration; 5],
}

impl Scanner {
    pub fn new(targets: Targets, bloom_mb: usize) -> Self {
        // Most hashed scripts in the snapshot were never spent from; size
        // the hidden-balance table for them plus some headroom.
        let expected =
            (SPACES.iter().map(|&s| targets.len(s)).sum::<usize>() as f64 * 1.1) as usize;
        Self {
            history: History::new(bloom_mb, expected),
            targets,
            inputs: 0,
            outputs: 0,
            prof: [Duration::ZERO; 5],
        }
    }

    /// Applies one block, given its raw bytes and its `spenttxouts` data.
    pub fn apply_block(&mut self, raw: &[u8], spent_raw: &[u8]) -> Result<BlockInfo> {
        let spent = parse_spent_txouts(spent_raw).context("parsing spent outputs")?;
        self.history.begin_block(block_time(raw)?);
        let mut a = Analyzer {
            scanner: self,
            spent: &spent,
            reveals: Vec::new(),
            txs: 0,
        };
        let info = scan_block(raw, &mut a)?;
        ensure!(
            a.txs == spent.len(),
            "spent outputs cover {} transactions, block has {}",
            spent.len(),
            a.txs
        );
        Ok(info)
    }

    fn save(&self, path: &Path, base: &str, next_height: u32) -> Result<()> {
        let tmp = path.with_extension("tmp");
        {
            let mut w = BufWriter::with_capacity(1 << 22, File::create(&tmp)?);
            w.write_all(STATE_MAGIC)?;
            w.write_all(&(base.len() as u64).to_le_bytes())?;
            w.write_all(base.as_bytes())?;
            w.write_all(&next_height.to_le_bytes())?;
            w.write_all(&self.inputs.to_le_bytes())?;
            w.write_all(&self.outputs.to_le_bytes())?;
            self.targets.write(&mut w)?;
            self.history.write(&mut w)?;
            w.into_inner()?.sync_all()?;
        }
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    /// Restores progress. Returns the next height to scan.
    pub(crate) fn load(&mut self, path: &Path, base: &str) -> Result<u32> {
        let mut r = BufReader::with_capacity(1 << 22, File::open(path)?);
        let mut b8 = [0u8; 8];
        r.read_exact(&mut b8)?;
        ensure!(
            &b8 == STATE_MAGIC,
            "{} is not a state file of this qscan version; delete it to start over",
            path.display()
        );
        r.read_exact(&mut b8)?;
        let mut saved = vec![0u8; u64::from_le_bytes(b8) as usize];
        r.read_exact(&mut saved)?;
        ensure!(
            saved == base.as_bytes(),
            "{} belongs to a different snapshot; delete it to start over",
            path.display()
        );
        let mut b4 = [0u8; 4];
        r.read_exact(&mut b4)?;
        r.read_exact(&mut b8)?;
        self.inputs = u64::from_le_bytes(b8);
        r.read_exact(&mut b8)?;
        self.outputs = u64::from_le_bytes(b8);
        self.targets.read(&mut r)?;
        self.history.read(&mut r)?;
        ensure!(r.read(&mut [0u8; 1])? == 0, "trailing data in state file");
        Ok(u32::from_le_bytes(b4))
    }
}

struct Analyzer<'a, 's> {
    scanner: &'a mut Scanner,
    spent: &'a SpentTxOuts<'s>,
    reveals: Vec<Target>,
    txs: usize,
}

fn key_of(pubkey: &[u8]) -> Target {
    Target {
        space: Space::KeyHash,
        prefix: prefix(&hash160(pubkey)),
    }
}

fn push_keys(out: &mut Vec<Target>, script: &[u8]) {
    out.extend(pushes(script).filter(|p| is_pubkey(p)).map(key_of));
}

/// Public keys a transaction shows. A key seen inside a multisig or
/// P2SH-wrapped spend also exposes any P2PKH/P2WPKH address of the same key.
pub(crate) fn key_reveals(out: &mut Vec<Target>, inputs: &[TxIn], outputs: &[TxOut]) {
    for i in inputs {
        push_keys(out, i.script_sig);
        if let Some(redeem) = pushes(i.script_sig).last() {
            push_keys(out, redeem);
        }
        out.extend(i.witness.iter().filter(|w| is_pubkey(w)).map(|w| key_of(w)));
        if let Some(script) = i.witness.last() {
            push_keys(out, script);
        }
    }
    for o in outputs {
        if classify_script(o.script).exposure() == Exposure::Exposed {
            push_keys(out, o.script);
        }
    }
}

impl Visitor for Analyzer<'_, '_> {
    fn tx(&mut self, index: usize, inputs: &[TxIn], outputs: &[TxOut]) -> Result<()> {
        let spent = self
            .spent
            .get(index)
            .context("no spent outputs for this transaction")?;
        ensure!(
            spent.len() == inputs.len(),
            "{} inputs but {} spent outputs",
            inputs.len(),
            spent.len()
        );
        self.txs = index + 1;
        let sc = &mut *self.scanner;
        sc.inputs += inputs.len() as u64;
        sc.outputs += outputs.len() as u64;
        self.reveals.clear();

        let t0 = Instant::now();
        // 1. Spends, judged by what was visible before this transaction.
        for &(value, script) in spent {
            let t = classify_script(script);
            let target = hash_target(t, script);
            sc.history.spend(value, t, target);
            self.reveals.extend(target);
        }

        // 2. What this transaction reveals: the spent scripts themselves
        //    (above), plus every public key it shows.
        key_reveals(&mut self.reveals, inputs, outputs);
        let t1 = Instant::now();
        for &r in &self.reveals {
            sc.targets.reveal(r.space, r.prefix);
        }
        let t2 = Instant::now();
        for &r in &self.reveals {
            sc.history.reveal(r);
        }
        let t3 = Instant::now();

        // 3. New outputs.
        for o in outputs {
            let t = classify_script(o.script);
            sc.history.create(o.value, t, hash_target(t, o.script));
        }
        let t4 = Instant::now();
        sc.prof[1] += t1 - t0;
        sc.prof[2] += t2 - t1;
        sc.prof[3] += t3 - t2;
        sc.prof[4] += t4 - t3;
        Ok(())
    }
}

pub(crate) struct Loaded {
    pub targets: Targets,
    pub header: Header,
    pub tip_height: u32,
}

pub(crate) fn open_snapshot(path: &Path) -> Result<SnapshotReader<BufReader<File>>> {
    let f = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    SnapshotReader::new(BufReader::with_capacity(1 << 22, f))
}

pub(crate) fn load_targets(path: &Path) -> Result<Loaded> {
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
    /// None until we set it: a previous run may have left the network paused.
    paused: Option<bool>,
}

impl NetGuard<'_> {
    fn set_paused(&mut self, paused: bool) -> Result<()> {
        if self.paused != Some(paused) {
            self.node.set_network_active(!paused)?;
            self.paused = Some(paused);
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
        if self.paused != Some(false) {
            if let Err(e) = self.node.set_network_active(true) {
                eprintln!(
                    "WARNING: could not resume node network ({e:#}); run `bitcoin-cli setnetworkactive true`"
                );
            }
        }
    }
}

pub(crate) struct Fetched {
    pub hash: [u8; 32],
    pub block: Vec<u8>,
    pub spent: Vec<u8>,
}

/// Block at `height` with its spent outputs, or `None` if the node does not
/// have them (yet, or any more).
pub(crate) fn fetch(node: &Node, height: u32) -> Result<Option<Fetched>> {
    let Fetch::Ok(hash) = node.block_hash(height)? else {
        return Ok(None);
    };
    let hex = to_display_hex(&hash);
    let Fetch::Ok(block) = node.block(&hex)? else {
        return Ok(None);
    };
    let Fetch::Ok(spent) = node.spent_txouts(&hex)? else {
        return Ok(None);
    };
    Ok(Some(Fetched { hash, block, spent }))
}

pub(crate) fn is_connection_error(e: &anyhow::Error) -> bool {
    e.chain()
        .any(|c| c.downcast_ref::<std::io::Error>().is_some())
}

fn btc(sats: u64) -> f64 {
    sats as f64 / SATS_PER_BTC
}

#[derive(Serialize)]
struct Output<'a> {
    snapshot: &'a Report,
    months: BTreeMap<String, Month>,
    check: Check,
}

#[derive(Serialize)]
struct Check {
    exposed_in_snapshot_sats: u64,
    exposed_by_history_sats: u64,
    anomalies: u64,
    bloom_false_positive_rate: f64,
}

pub fn run(
    snapshot: &Path,
    state: &Path,
    node: &Node,
    bloom_mb: usize,
    json: Option<&Path>,
) -> Result<()> {
    let Loaded {
        targets,
        header,
        tip_height,
    } = load_targets(snapshot)?;
    let base = header.base_block_hash.clone();
    let mut sc = Scanner::new(targets, bloom_mb);
    eprintln!(
        "  memory: {:.1} GB targets, {:.1} GB Bloom filter, {:.1} GB hidden balances",
        sc.targets.bytes() as f64 / 1e9,
        sc.history.bloom().bytes() as f64 / 1e9,
        sc.history.hidden_bytes() as f64 / 1e9
    );

    let mut height = if state.exists() {
        eprintln!("Loading saved progress from {} ...", state.display());
        let h = sc.load(state, &base)?;
        eprintln!("Resuming at block {h}");
        h
    } else {
        0
    };

    if height <= tip_height && !scan(node, &mut sc, &mut height, tip_height, &base, state)? {
        return Ok(()); // stopped by the user; progress saved
    }

    // Second pass over the snapshot to total up amounts.
    let mut r = open_snapshot(snapshot)?;
    let mut report = Report::new(&r.header);
    report.history_scanned = true;
    while let Some(c) = r.next_coin()? {
        let reused = c.target.is_some_and(|t| sc.targets.is_revealed(t));
        report.add(&c, reused);
    }
    report.print();

    let months = sc.history.months();
    print_flows(&months);

    let exposed: u64 = report
        .by_exposure
        .iter()
        .filter(|(e, _)| matches!(e, Exposure::Exposed | Exposure::ExposedByReuse))
        .map(|(_, b)| b.sats)
        .sum();
    let check = Check {
        exposed_in_snapshot_sats: exposed,
        exposed_by_history_sats: sc.history.stock(),
        anomalies: sc.history.anomalies,
        bloom_false_positive_rate: sc.history.bloom().false_positive_rate(),
    };
    println!("\nConsistency check");
    println!(
        "  exposed in snapshot:          {:>14.2} BTC",
        btc(check.exposed_in_snapshot_sats)
    );
    println!(
        "  exposed by history replay:    {:>14.2} BTC ({:+.3}%)",
        btc(check.exposed_by_history_sats),
        (check.exposed_by_history_sats as f64 / check.exposed_in_snapshot_sats.max(1) as f64 - 1.0)
            * 100.0
    );
    println!("  accounting anomalies:         {:>14}", check.anomalies);
    println!(
        "  Bloom false positive rate:    {:>13.3}%",
        check.bloom_false_positive_rate * 100.0
    );

    if let Some(out) = json {
        let o = Output {
            snapshot: &report,
            months,
            check,
        };
        std::fs::write(out, serde_json::to_string_pretty(&o)?)
            .with_context(|| format!("writing {}", out.display()))?;
        eprintln!("\nJSON written to {}", out.display());
    }
    Ok(())
}

fn print_flows(months: &BTreeMap<String, Month>) {
    let mut years: BTreeMap<&str, Month> = BTreeMap::new();
    for (m, f) in months {
        let y = years.entry(&m[..4]).or_default();
        y.new_exposed_type += f.new_exposed_type;
        y.new_reused += f.new_reused;
        y.revealed_later += f.revealed_later;
        y.spent_exposed_type += f.spent_exposed_type;
        y.spent_reused += f.spent_reused;
        y.stock_end = f.stock_end;
    }
    println!("\nExposure flows (BTC)");
    let head = format!(
        "{:<8} {:>12} {:>12} {:>12} {:>12} {:>12} {:>12}",
        "Period", "New:type", "New:reused", "Revealed", "Spent", "Net", "Stock"
    );
    let row = |label: &str, f: &Month| {
        let inflow = f.new_exposed_type + f.new_reused + f.revealed_later;
        let outflow = f.spent_exposed_type + f.spent_reused;
        println!(
            "{:<8} {:>12.0} {:>12.0} {:>12.0} {:>12.0} {:>+12.0} {:>12.0}",
            label,
            btc(f.new_exposed_type),
            btc(f.new_reused),
            btc(f.revealed_later),
            btc(outflow),
            btc(inflow) - btc(outflow),
            btc(f.stock_end)
        );
    };
    println!("{head}");
    for (y, f) in &years {
        row(y, f);
    }
    println!("\nLast 12 months\n{head}");
    for (m, f) in months.iter().rev().take(12).rev() {
        row(m, f);
    }
}

/// Returns false if stopped by the user before finishing.
fn scan(
    node: &Node,
    sc: &mut Scanner,
    height: &mut u32,
    tip_height: u32,
    base: &str,
    state: &Path,
) -> Result<bool> {
    let mut net = NetGuard { node, paused: None };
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
    // Blocks below the last saved height are never needed again, even after a
    // crash, so only those may be pruned.
    let saved = std::cell::Cell::new(*height);
    let mut prune_requested = 0u32;
    let mut last_blocks = 0u32;
    let mut last_change = Instant::now();
    let save = |sc: &Scanner, h: u32| -> Result<()> {
        eprintln!("  saving progress at block {h} ...");
        sc.save(state, base, h)?;
        saved.set(h);
        Ok(())
    };

    while *height <= tip_height {
        if stop.load(Ordering::Relaxed) {
            save(sc, *height)?;
            eprintln!(
                "Stopped at block {height}; progress saved. Run the same command to continue."
            );
            return Ok(false);
        }
        let info = match node.chain_info() {
            Ok(i) => {
                waiting = false;
                i
            }
            Err(e) if is_connection_error(&e) => {
                if !waiting {
                    eprintln!("  waiting for bitcoind ({e:#})");
                    save(sc, *height)?;
                    last_save = Instant::now();
                    waiting = true;
                }
                std::thread::sleep(Duration::from_secs(5));
                continue;
            }
            Err(e) => return Err(e),
        };
        if let Some(p) = info.pruneheight {
            if p > *height {
                bail!(
                    "block {height} was pruned before it could be read (node prune height {p}). \
                     Restart the sync with `bitcoind -reindex` and delete {}",
                    state.display()
                );
            }
            if info.automatic_pruning != Some(false) {
                bail!(
                    "the node prunes automatically and can delete blocks before they are read. \
                     Set `prune=1` in bitcoin.conf (manual pruning: qscan tells the node what \
                     it may delete) and restart bitcoind"
                );
            }
            let keep_from = saved.get().saturating_sub(10);
            if keep_from > prune_requested + 1_000 {
                match node.prune_blockchain(keep_from) {
                    Ok(()) => prune_requested = keep_from,
                    Err(e) => eprintln!("  warning: pruneblockchain {keep_from} failed ({e:#})"),
                }
            }
        }
        if info.blocks != last_blocks {
            last_blocks = info.blocks;
            last_change = Instant::now();
        }
        let gap = info.blocks.min(tip_height).saturating_sub(*height);
        if gap >= MAX_AHEAD {
            net.set_paused(true)?;
        } else if gap <= RESUME_AT {
            net.set_paused(false)?;
        }
        // Read only from an idle node: paused and done validating, or at the
        // network's tip.
        if info.blocks < *height || last_change.elapsed() < NODE_IDLE {
            std::thread::sleep(Duration::from_secs(2));
            continue;
        }

        // Process everything the node has validated so far.
        while *height <= info.blocks.min(tip_height) && !stop.load(Ordering::Relaxed) {
            let tf = Instant::now();
            let fetched = fetch(node, *height);
            sc.prof[0] += tf.elapsed();
            let f = match fetched {
                Ok(Some(f)) => f,
                // Reorg or block pruned (caught by the check above): re-check chain info.
                Ok(None) => {
                    std::thread::sleep(Duration::from_secs(1));
                    break;
                }
                // Node stopped: the outer loop waits for it.
                Err(e) if is_connection_error(&e) => break,
                Err(e) => return Err(e),
            };
            let hex = to_display_hex(&f.hash);
            let got = sc
                .apply_block(&f.block, &f.spent)
                .with_context(|| format!("block {height} ({hex})"))?;
            if got.hash != f.hash {
                bail!(
                    "block {height}: node returned block {} instead of {hex}",
                    to_display_hex(&got.hash)
                );
            }
            if *height == tip_height && hex != base {
                bail!("block {height} is {hex}, but the snapshot was taken at {base}; is this the same chain?");
            }
            *height += 1;

            if last_save.elapsed() > SAVE_EVERY {
                save(sc, *height)?;
                last_save = Instant::now();
            }
            if last_log.elapsed() > Duration::from_secs(60) {
                let rate = (*height - start_height) as f64 / start.elapsed().as_secs_f64();
                eprintln!(
                    "  block {}/{} ({:.1}%), node at {}, {:.0} blocks/s, exposed {:.0} BTC, \
                     {} hidden scripts, Bloom fp {:.3}%",
                    height,
                    tip_height,
                    *height as f64 * 100.0 / tip_height.max(1) as f64,
                    info.blocks,
                    rate,
                    btc(sc.history.stock()),
                    sc.history.hidden_scripts(),
                    sc.history.bloom().false_positive_rate() * 100.0
                );
                let p = std::mem::take(&mut sc.prof).map(|d| d.as_secs_f64());
                eprintln!(
                    "    last {:.0}s: fetch {:.1}s, spends {:.1}s, target reveals {:.1}s, \
                     history reveals {:.1}s, new outputs {:.1}s",
                    last_log.elapsed().as_secs_f64().min(3600.0),
                    p[0],
                    p[1],
                    p[2],
                    p[3],
                    p[4]
                );
                last_log = Instant::now();
            }
            // Re-check how far ahead the node is regularly while catching up.
            if (*height - start_height).is_multiple_of(500) {
                break;
            }
        }
    }
    save(sc, *height)?;
    eprintln!("History scan done in {:.1?}", start.elapsed());
    Ok(true)
}

/// Parses `count` recent blocks from a running node and checks that blocks
/// and spent outputs line up. History numbers are meaningless here because
/// the scan does not start at genesis.
pub fn probe(node: &Node, from: u32, count: u32) -> Result<()> {
    let mut targets = Targets::default();
    targets.finish();
    let mut sc = Scanner::new(targets, 16);
    let start = Instant::now();
    let mut bytes = 0;
    for h in from..from + count {
        let f = fetch(node, h)?.with_context(|| format!("block {h} not available"))?;
        bytes += f.block.len();
        let info = sc
            .apply_block(&f.block, &f.spent)
            .with_context(|| format!("block {h}"))?;
        ensure!(info.hash == f.hash, "block {h}: hash mismatch");
    }
    let secs = start.elapsed().as_secs_f64();
    println!(
        "{count} blocks OK ({:.1} MB): {} inputs matched to spent outputs, {} outputs, {:.1} ms/block",
        bytes as f64 / 1e6,
        sc.inputs,
        sc.outputs,
        secs * 1000.0 / count as f64
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::tests::GENESIS;
    use crate::hash::sha256;
    use std::net::TcpListener;

    fn genesis_raw() -> Vec<u8> {
        (0..GENESIS.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&GENESIS[i..i + 2], 16).unwrap())
            .collect()
    }

    /// spenttxouts for a block whose only transaction is the coinbase.
    const COINBASE_ONLY: [u8; 2] = [0x01, 0x00];

    const GENESIS_H160: [u8; 20] = [
        0x62, 0xe9, 0x07, 0xb1, 0x5c, 0xbf, 0x27, 0xd5, 0x42, 0x53, 0x99, 0xeb, 0xf6, 0xf0, 0xfb,
        0x50, 0xeb, 0xb8, 0x8f, 0x18,
    ];

    fn kh(h: &[u8]) -> Target {
        Target {
            space: Space::KeyHash,
            prefix: prefix(h),
        }
    }

    fn scanner_watching(ts: &[Target]) -> Scanner {
        let mut targets = Targets::default();
        for &t in ts {
            targets.push(t);
        }
        targets.finish();
        Scanner::new(targets, 1)
    }

    #[test]
    fn genesis_reveals_satoshi_key_hash() {
        let target = kh(&GENESIS_H160);
        let mut sc = scanner_watching(&[target]);
        let info = sc.apply_block(&genesis_raw(), &COINBASE_ONLY).unwrap();
        assert_eq!(to_display_hex(&info.hash).len(), 64);
        assert!(sc.targets.is_revealed(target));
        assert_eq!(sc.history.stock(), 5_000_000_000); // the P2PK coinbase
    }

    #[test]
    fn spent_outputs_must_line_up() {
        let mut sc = scanner_watching(&[]);
        assert!(sc.apply_block(&genesis_raw(), &[0x02, 0x00, 0x00]).is_err());
        assert!(sc.apply_block(&genesis_raw(), &[0x01, 0x01]).is_err());
    }

    fn p2sh(redeem: &[u8]) -> Vec<u8> {
        [&[0xa9, 0x14][..], &hash160(redeem), &[0x87]].concat()
    }

    fn p2wsh(script: &[u8]) -> Vec<u8> {
        [&[0x00, 0x20][..], &sha256(script)].concat()
    }

    #[test]
    fn spends_reveal_each_kind() {
        let pk = [0x03u8; 33];
        let redeem = [&[0x00, 0x14][..], &hash160(&pk)].concat(); // P2SH-P2WPKH
        let multisig_key = [0x02u8; 33];
        let wscript = [&[0x51, 33][..], &multisig_key, &[0x51, 0xae]].concat();
        let sh = Target {
            space: Space::ScriptHash,
            prefix: prefix(&hash160(&redeem)),
        };
        let wsh = Target {
            space: Space::WitnessScriptHash,
            prefix: prefix(&sha256(&wscript)),
        };
        let watched = [kh(&hash160(&pk)), sh, wsh, kh(&hash160(&multisig_key))];
        let mut sc = scanner_watching(&watched);
        // Fund both scripts so the history knows them as hidden.
        sc.history.begin_block(1_700_000_000);
        let (sh_spk, wsh_spk) = (p2sh(&redeem), p2wsh(&wscript));
        for (v, s) in [(10, &sh_spk), (20, &wsh_spk), (5, &sh_spk)] {
            let t = classify_script(s);
            sc.history.create(v, t, hash_target(t, s));
        }

        let sig = [&[redeem.len() as u8][..], &redeem].concat();
        let sigdata = [0x30u8; 72];
        let w1: [&[u8]; 2] = [&sigdata, &pk];
        let w2: [&[u8]; 3] = [&[], &sigdata, &wscript];
        let inputs = [
            TxIn {
                script_sig: &sig,
                witness: &w1,
            },
            TxIn {
                script_sig: &[],
                witness: &w2,
            },
        ];
        let spent = vec![vec![], vec![(10, &sh_spk[..]), (20, &wsh_spk[..])]];
        let mut a = Analyzer {
            scanner: &mut sc,
            spent: &spent,
            reveals: Vec::new(),
            txs: 0,
        };
        a.tx(1, &inputs, &[]).unwrap();

        for t in watched {
            assert!(sc.targets.is_revealed(t), "{t:?}");
        }
        // The 5 left on the P2SH address became exposed.
        assert_eq!(sc.history.stock(), 5);
        assert_eq!(sc.history.anomalies, 0);
    }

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
                let hex = to_display_hex(&hash);
                let (status, body): (&str, Vec<u8>) = match path.as_str() {
                    "/rest/chaininfo.json" => ("200 OK", br#"{"blocks":0}"#.to_vec()),
                    // JSON-RPC (setnetworkactive).
                    "/" => ("200 OK", br#"{"result":true,"error":null}"#.to_vec()),
                    "/rest/blockhashbyheight/0.bin" => ("200 OK", hash.to_vec()),
                    p if p == format!("/rest/block/{hex}.bin") => ("200 OK", raw.clone()),
                    p if p == format!("/rest/spenttxouts/{hex}.bin") => {
                        ("200 OK", COINBASE_ONLY.to_vec())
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
        std::fs::write(dir.join(".cookie"), "__cookie__:secret").unwrap();

        // Snapshot at the genesis block with one coin paying to Satoshi's P2PKH.
        let hash = crate::hash::sha256d(&genesis_raw()[..80]);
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

        let node = Node::new(fake_node(), dir.clone());
        let json = dir.join("report.json");
        let state = dir.join("state.bin");
        run(&snapshot, &state, &node, 1, Some(&json)).unwrap();

        let report: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&json).unwrap()).unwrap();
        let snap = &report["snapshot"];
        assert_eq!(
            snap["by_exposure"]["ExposedByReuse"]["sats"],
            5_000_000_000u64
        );
        assert_eq!(snap["history_scanned"], true);
        assert_eq!(
            report["months"]["2009-01"]["new_exposed_type"],
            5_000_000_000u64
        );
        assert_eq!(report["check"]["anomalies"], 0);
        assert!(state.exists());

        // Saved state loads back.
        let base = open_snapshot(&snapshot).unwrap().header.base_block_hash;
        let mut sc = scanner_watching(&[kh(&GENESIS_H160)]);
        assert_eq!(sc.load(&state, &base).unwrap(), 1);
        assert_eq!(sc.history.stock(), 5_000_000_000);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
