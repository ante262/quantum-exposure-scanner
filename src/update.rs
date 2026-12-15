//! `checkpoint`: full scan + snapshot -> ledger. `update`: ledger + new blocks.

use crate::block::{block_time, parse_spent_txouts, scan_block, SpentTxOuts, TxIn, TxOut, Visitor};
use crate::classify::{classify_script, hash_target, Target, SPACES};
use crate::hash::to_display_hex;
use crate::history::Month;
use crate::ledger::{Checkpoint, Ledger, Totals};
use crate::node::{Fetch, Node};
use crate::reuse::{
    fetch, is_connection_error, key_reveals, load_targets, open_snapshot, Loaded, Scanner,
};
use anyhow::{bail, ensure, Context, Result};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufReader, BufWriter, Write};
use std::path::Path;
use std::time::{Duration, Instant};

/// Stay this far below the tip, so a reorg cannot invalidate the ledger.
const CONFIRMATIONS: u32 = 6;
/// Blocks left on a pruned node for `audit` (about six weeks).
const KEEP_BLOCKS: u32 = 6_000;
/// Room for scripts revealed after the checkpoint: a few years' worth.
const RECENT_MB: usize = 512;

pub fn checkpoint(snapshot: &Path, state: &Path, bloom_mb: usize, out: &Path) -> Result<()> {
    ensure!(
        !out.exists(),
        "{} already exists; delete it to start over from the checkpoint",
        out.display()
    );
    let Loaded {
        targets,
        header,
        tip_height,
    } = load_targets(snapshot)?;
    let mut sc = Scanner::new(targets, bloom_mb);
    eprintln!("Loading {} ...", state.display());
    let next = sc.load(state, &header.base_block_hash)?;
    ensure!(
        next == tip_height + 1,
        "the scan stopped at block {next}, the snapshot is at {tip_height}; finish `reuse` first"
    );
    let replayed = sc.history.stock();
    let Scanner {
        targets, history, ..
    } = sc;
    let scripts: usize = SPACES.iter().map(|&s| targets.len(s)).sum();
    let (bloom, months) = history.into_bloom_and_months();
    let mut l = Ledger::new(bloom, RECENT_MB, scripts + scripts / 4, months);

    eprintln!("Building exact balances from the snapshot ...");
    let mut r = open_snapshot(snapshot)?;
    let mut false_positives = 0;
    while let Some(c) = r.next_coin()? {
        let revealed = c.target.is_some_and(|t| targets.is_revealed(t));
        false_positives += l.add_snapshot_coin(c.amount, c.script_type, c.target, revealed) as u64;
    }
    l.finish_checkpoint(
        tip_height,
        header.base_block_hash,
        false_positives,
        replayed,
    );
    save(&l, out)?;
    eprintln!(
        "{} never-revealed scripts; the filter wrongly calls {:.3}% of them revealed",
        l.hidden_scripts(),
        l.checkpoint.false_positive_rate * 100.0
    );
    print(&l, None);
    Ok(())
}

fn save(l: &Ledger, path: &Path) -> Result<()> {
    let tmp = path.with_extension("tmp");
    let mut w = BufWriter::with_capacity(1 << 22, File::create(&tmp)?);
    l.write(&mut w)?;
    w.into_inner()?.sync_all()?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// A transaction that took at least `MIN_MOVE` out of exposure.
struct Move {
    height: u32,
    index: usize,
    sats: u64,
}

const MIN_MOVE: u64 = 1_000 * 100_000_000;

struct Apply<'a, 's> {
    ledger: &'a mut Ledger,
    moves: &'a mut Vec<Move>,
    height: u32,
    spent: &'a SpentTxOuts<'s>,
    reveals: Vec<Target>,
    txs: usize,
}

impl Visitor for Apply<'_, '_> {
    fn tx(&mut self, index: usize, inputs: &[TxIn], outputs: &[TxOut]) -> Result<()> {
        let spent = self.spent.get(index).context("no spent outputs")?;
        ensure!(
            spent.len() == inputs.len(),
            "spent outputs do not line up with inputs"
        );
        self.txs = index + 1;
        self.reveals.clear();
        let before = self.ledger.exposed();
        // Same order as the full scan: spends are judged before this
        // transaction's reveals, new outputs after them.
        for &(value, script) in spent {
            let t = classify_script(script);
            let target = hash_target(t, script);
            self.ledger.spend(value, t, target)?;
            self.reveals.extend(target);
        }
        key_reveals(&mut self.reveals, inputs, outputs);
        for &r in &self.reveals {
            self.ledger.reveal(r)?;
        }
        for o in outputs {
            let t = classify_script(o.script);
            self.ledger
                .create(o.value, t, hash_target(t, o.script), o.script.len());
        }
        let sats = before.saturating_sub(self.ledger.exposed());
        if sats >= MIN_MOVE {
            self.moves.push(Move {
                height: self.height,
                index,
                sats,
            });
        }
        Ok(())
    }
}

fn apply_block(
    l: &mut Ledger,
    moves: &mut Vec<Move>,
    height: u32,
    raw: &[u8],
    spent_raw: &[u8],
) -> Result<()> {
    let prev: [u8; 32] = raw
        .get(4..36)
        .context("block too short")?
        .try_into()
        .expect("32 bytes");
    ensure!(
        to_display_hex(&prev) == l.totals.block_hash,
        "does not follow block {} ({})",
        l.totals.height,
        l.totals.block_hash
    );
    let spent = parse_spent_txouts(spent_raw)?;
    l.begin_block(block_time(raw)?);
    let mut v = Apply {
        ledger: l,
        moves,
        height,
        spent: &spent,
        reveals: Vec::new(),
        txs: 0,
    };
    let info = scan_block(raw, &mut v)?;
    ensure!(
        v.txs == spent.len(),
        "spent outputs cover other transactions"
    );
    l.end_block(height, to_display_hex(&info.hash))
}

/// Waits until the node has caught up with the network; returns its tip.
fn wait_for_sync(node: &Node) -> Result<u32> {
    let mut last = Instant::now();
    let mut first = true;
    loop {
        let status = match node.chain_info() {
            Ok(i) if !i.initialblockdownload && i.blocks >= i.headers => return Ok(i.blocks),
            Ok(i) => format!("node at block {} of {}", i.blocks, i.headers),
            Err(e) if is_connection_error(&e) => "waiting for bitcoind".into(),
            Err(e) => return Err(e),
        };
        if first || last.elapsed() > Duration::from_secs(60) {
            eprintln!("  {status}");
            last = Instant::now();
            first = false;
        }
        std::thread::sleep(Duration::from_secs(3));
    }
}

#[derive(Serialize)]
struct Output<'a> {
    totals: &'a Totals,
    /// Estimated share of `exposed_by_reuse_sats` that is not really exposed.
    false_positive_sats: u64,
    checkpoint: &'a Checkpoint,
    months: &'a BTreeMap<String, Month>,
}

pub fn run(
    path: &Path,
    node: &Node,
    to: Option<u32>,
    json: Option<&Path>,
    csv: Option<&Path>,
) -> Result<()> {
    // With an explicit target the node only needs to have that block.
    let end = match to {
        Some(h) => h,
        None => wait_for_sync(node)?.saturating_sub(CONFIRMATIONS),
    };
    eprintln!("Loading {} ...", path.display());
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut l = Ledger::read(&mut BufReader::with_capacity(1 << 22, file))?;
    let before = l.totals.clone();

    match node.block_hash(before.height)? {
        Fetch::Ok(h) if to_display_hex(&h) == before.block_hash => {}
        _ => bail!(
            "the node's block {} is not the one in {}",
            before.height,
            path.display()
        ),
    }
    let start = Instant::now();
    let mut moves = Vec::new();
    for h in before.height + 1..=end {
        let f = fetch(node, h)?.with_context(|| format!("block {h} is not on the node"))?;
        apply_block(&mut l, &mut moves, h, &f.block, &f.spent)
            .with_context(|| format!("block {h}"))?;
        if h.is_multiple_of(1000) {
            eprintln!("  block {h}/{end}, {:.0?}", start.elapsed());
        }
    }
    let blocks = l.totals.height - before.height;
    if blocks > 0 {
        eprintln!(
            "Read {blocks} blocks in {:.1?}; saving ...",
            start.elapsed()
        );
        save(&l, path)?;
        if node.chain_info()?.automatic_pruning == Some(false) {
            let keep = l.totals.height.saturating_sub(KEEP_BLOCKS);
            if let Err(e) = node.prune_blockchain(keep) {
                eprintln!("  warning: pruneblockchain {keep} failed ({e:#})");
            }
        }
    } else {
        eprintln!("No new blocks.");
    }
    print(&l, Some(&before));
    print_moves(node, moves)?;

    if let Some(p) = json {
        let o = Output {
            totals: &l.totals,
            false_positive_sats: l.false_positive_sats(),
            checkpoint: &l.checkpoint,
            months: &l.months,
        };
        std::fs::write(p, serde_json::to_string_pretty(&o)? + "\n")
            .with_context(|| format!("writing {}", p.display()))?;
    }
    if let Some(p) = csv {
        append_csv(p, &l)?;
    }
    Ok(())
}

fn print_moves(node: &Node, mut moves: Vec<Move>) -> Result<()> {
    if moves.is_empty() {
        return Ok(());
    }
    let total: u64 = moves.iter().map(|m| m.sats).sum();
    println!(
        "\n{} transactions each moved at least {:.0} BTC out of exposure, {:.0} BTC in all. Largest:",
        moves.len(),
        btc(MIN_MOVE),
        btc(total)
    );
    moves.sort_by_key(|m| std::cmp::Reverse(m.sats));
    for m in moves.iter().take(TOP_MOVES) {
        let Fetch::Ok(hash) = node.block_hash(m.height)? else {
            bail!("block {} vanished", m.height);
        };
        let txids = node.block_txids(&to_display_hex(&hash))?;
        println!(
            "  {} {} {:>10.0} BTC",
            txids[m.index],
            m.height,
            btc(m.sats)
        );
    }
    Ok(())
}

const TOP_MOVES: usize = 20;
const CSV_HEADER: &str = "date,height,supply_btc,exposed_btc,exposed_pct,by_type_btc,by_reuse_btc";

fn append_csv(path: &Path, l: &Ledger) -> Result<()> {
    let mut s = if path.exists() {
        std::fs::read_to_string(path)?
    } else {
        format!("{CSV_HEADER}\n")
    };
    let t = &l.totals;
    let height = t.height.to_string();
    if s.lines().any(|x| x.split(',').nth(1) == Some(&height)) {
        return Ok(());
    }
    let reuse = t.exposed_by_reuse_sats - l.false_positive_sats();
    let exposed = t.exposed_by_type_sats + reuse;
    s += &format!(
        "{},{},{:.2},{:.2},{:.2},{:.2},{:.2}\n",
        t.date,
        t.height,
        btc(t.supply_sats),
        btc(exposed),
        100.0 * exposed as f64 / t.supply_sats as f64,
        btc(t.exposed_by_type_sats),
        btc(reuse)
    );
    File::create(path)?.write_all(s.as_bytes())?;
    Ok(())
}

fn btc(sats: u64) -> f64 {
    sats as f64 / 100_000_000.0
}

fn print(l: &Ledger, before: Option<&Totals>) {
    let t = &l.totals;
    let fp = l.false_positive_sats();
    println!("Block {} {} {}", t.height, t.date, t.block_hash);
    println!("{:<28} {:>16} {:>8} {:>14}", "", "BTC", "Supply", "Change");
    let row = |label: &str, now: u64, old: Option<u64>| {
        let change = old.map_or(String::new(), |o| format!("{:+.2}", btc(now) - btc(o)));
        println!(
            "{label:<28} {:>16.2} {:>7.2}% {change:>14}",
            btc(now),
            100.0 * now as f64 / t.supply_sats as f64
        );
    };
    let reuse = |t: &Totals| t.exposed_by_reuse_sats - l.false_positives_at(t);
    type Get<'a> = &'a dyn Fn(&Totals) -> u64;
    let rows: [(&str, Get); 6] = [
        ("Exposed by output type", &|t| t.exposed_by_type_sats),
        ("Exposed by reuse", &reuse),
        ("Exposed", &|t| t.exposed_by_type_sats + reuse(t)),
        ("Never revealed", &|t| {
            t.hidden_sats + l.false_positives_at(t)
        }),
        ("Other scripts", &|t| t.other_sats),
        ("Supply", &|t| t.supply_sats),
    ];
    for (label, f) in rows {
        row(label, f(t), before.map(f));
    }
    println!(
        "\nEstimated false positives already moved from reuse to never revealed: {:.2} BTC",
        btc(fp)
    );
    if let Some(b) = before {
        println!("Change is since block {}.", b.height);
    }
}
