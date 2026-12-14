//! What moved coins into and out of exposure over a range of blocks.
//!
//! Meant for checking a month of the flow table against the transactions
//! behind it. Exposure is judged as in the full history scan, but "revealed"
//! only knows keys seen since `warmup_from`: an address last used before
//! that counts as hidden. Outflows are therefore a lower bound.

use crate::block::{block_time, parse_spent_txouts, scan_block, SpentTxOuts, TxIn, TxOut, Visitor};
use crate::classify::{classify_script, hash_target, Exposure, ScriptType, Target};
use crate::hash::to_display_hex;
use crate::history::date_of;
use crate::node::Node;
use crate::reuse::{fetch, key_reveals};
use anyhow::{bail, ensure, Context, Result};
use std::collections::{BTreeMap, HashSet};
use std::time::Instant;

const SATS_PER_BTC: f64 = 100_000_000.0;

#[derive(Default)]
struct Day {
    out: u64,
    into: u64,
    txs: u64,
}

struct Move {
    height: u32,
    index: usize,
    out: u64,
    into: u64,
    total: u64,
    inputs: usize,
    outputs: usize,
}

#[derive(Default)]
struct Audit {
    revealed: HashSet<(u8, u64)>,
    reveals: Vec<Target>,
    record: bool,
    height: u32,
    date: String,
    days: BTreeMap<String, Day>,
    moves: Vec<Move>,
}

impl Audit {
    fn exposed(&self, t: ScriptType, target: Option<Target>) -> bool {
        match t.exposure() {
            Exposure::Exposed => true,
            Exposure::HashedNeedsHistory => {
                target.is_some_and(|x| self.revealed.contains(&(x.space as u8, x.prefix)))
            }
            _ => false,
        }
    }
}

struct Block<'a, 's> {
    audit: &'a mut Audit,
    spent: &'a SpentTxOuts<'s>,
}

impl Visitor for Block<'_, '_> {
    fn tx(&mut self, index: usize, inputs: &[TxIn], outputs: &[TxOut]) -> Result<()> {
        let spent = self.spent.get(index).context("no spent outputs")?;
        ensure!(spent.len() == inputs.len(), "spent outputs do not line up");
        let a = &mut *self.audit;
        a.reveals.clear();

        // Same order as the history scan: spends judged before this
        // transaction's reveals, new outputs after them.
        let (mut out, mut total) = (0, 0);
        for &(value, script) in spent {
            let t = classify_script(script);
            let target = hash_target(t, script);
            total += value;
            if a.exposed(t, target) {
                out += value;
            }
            a.reveals.extend(target);
        }
        key_reveals(&mut a.reveals, inputs, outputs);
        for r in std::mem::take(&mut a.reveals) {
            a.revealed.insert((r.space as u8, r.prefix));
        }
        let mut into = 0;
        for o in outputs {
            let t = classify_script(o.script);
            if a.exposed(t, hash_target(t, o.script)) {
                into += o.value;
            }
        }

        if a.record {
            let d = a.days.entry(a.date.clone()).or_default();
            d.out += out;
            d.into += into;
            d.txs += 1;
            if out.abs_diff(into) >= 100 * SATS_PER_BTC as u64 {
                a.moves.push(Move {
                    height: a.height,
                    index,
                    out,
                    into,
                    total,
                    inputs: inputs.len(),
                    outputs: outputs.len(),
                });
            }
        }
        Ok(())
    }
}

fn btc(sats: u64) -> f64 {
    sats as f64 / SATS_PER_BTC
}

pub fn run(node: &Node, warmup_from: u32, from: u32, to: u32, top: usize) -> Result<()> {
    ensure!(
        warmup_from <= from && from <= to,
        "need warmup-from <= from <= to"
    );
    let mut a = Audit::default();
    let start = Instant::now();
    for h in warmup_from..=to {
        let Some(f) = fetch(node, h)? else {
            bail!("block {h} is not available on the node (pruned?)");
        };
        let spent = parse_spent_txouts(&f.spent)?;
        a.height = h;
        a.record = h >= from;
        a.date = date_of(block_time(&f.block)?);
        let mut v = Block {
            audit: &mut a,
            spent: &spent,
        };
        scan_block(&f.block, &mut v).with_context(|| format!("block {h}"))?;
        if (h - warmup_from).is_multiple_of(500) {
            eprintln!(
                "  block {h} ({}), {} revealed keys, {:.0?}",
                a.date,
                a.revealed.len(),
                start.elapsed()
            );
        }
    }

    println!(
        "Exposure moved per day, blocks {from}-{to} (keys revealed since block {warmup_from})"
    );
    println!(
        "{:<12} {:>10} {:>12} {:>12} {:>12}",
        "Day", "Txs", "Out (BTC)", "In (BTC)", "Net"
    );
    let (mut out, mut into) = (0, 0);
    for (d, v) in &a.days {
        out += v.out;
        into += v.into;
        println!(
            "{:<12} {:>10} {:>12.0} {:>12.0} {:>+12.0}",
            d,
            v.txs,
            btc(v.out),
            btc(v.into),
            btc(v.into) - btc(v.out)
        );
    }
    println!(
        "{:<12} {:>10} {:>12.0} {:>12.0} {:>+12.0}",
        "Total",
        "",
        btc(out),
        btc(into),
        btc(into) - btc(out)
    );

    a.moves
        .sort_by_key(|m| std::cmp::Reverse(m.out.saturating_sub(m.into)));
    println!("\nLargest net moves out of exposure");
    println!(
        "{:<66} {:>8} {:>11} {:>11} {:>11} {:>7}",
        "Transaction", "Height", "Out", "In", "Value", "In/Out"
    );
    let mut txids: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    let mut shown_net = 0u64;
    for m in a.moves.iter().take(top).filter(|m| m.out > m.into) {
        if let std::collections::btree_map::Entry::Vacant(e) = txids.entry(m.height) {
            let hash = match node.block_hash(m.height)? {
                crate::node::Fetch::Ok(h) => to_display_hex(&h),
                crate::node::Fetch::NotFound => bail!("block {} vanished", m.height),
            };
            e.insert(node.block_txids(&hash)?);
        }
        shown_net += m.out - m.into;
        println!(
            "{:<66} {:>8} {:>11.1} {:>11.1} {:>11.1} {:>3}/{:<3}",
            txids[&m.height][m.index],
            m.height,
            btc(m.out),
            btc(m.into),
            btc(m.total),
            m.inputs,
            m.outputs
        );
    }
    println!(
        "These {} transactions: net {:.0} BTC out of exposure ({:.0}% of the period's net)",
        top.min(a.moves.len()),
        btc(shown_net),
        if out > into {
            100.0 * shown_net as f64 / (out - into) as f64
        } else {
            f64::NAN
        }
    );
    Ok(())
}
