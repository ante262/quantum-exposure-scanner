//! Running totals that can be extended block by block.
//!
//! A full scan plus the snapshot it ends at give the exact state at one
//! block: which funded scripts were never revealed, and their balances.
//! From there every new block only moves satoshis between four buckets
//! (exposed by type, exposed by reuse, hidden, other), whose sum must stay
//! equal to the supply.
//!
//! One thing stays approximate. Scripts revealed before the checkpoint are
//! known only through the full scan's Bloom filter, so a small share of
//! brand-new scripts looks already revealed. That share is measured at the
//! checkpoint, and the balance it misplaces is estimated and reported.

use crate::classify::{Exposure, ScriptType, Target};
use crate::history::{date_of, key, month_of, read_u64, Bloom, HiddenMap, Month};
use anyhow::{bail, ensure, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{Read, Write};

const MAGIC: &[u8; 8] = b"qscanld1";
/// Marks a balance whose script was first funded after the checkpoint.
/// The supply fits in 51 bits, so the top bit is free.
const NEW: u64 = 1 << 63;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Totals {
    pub height: u32,
    pub block_hash: String,
    pub date: String,
    pub supply_sats: u64,
    pub exposed_by_type_sats: u64,
    /// Includes `false_positive_sats`.
    pub exposed_by_reuse_sats: u64,
    pub hidden_sats: u64,
    pub other_sats: u64,
    /// Part of `hidden_sats` on scripts first funded after the checkpoint.
    pub new_hidden_sats: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Checkpoint {
    pub height: u32,
    pub month: String,
    /// Exposed stock by history replay, the basis of earlier months.
    pub replayed_exposed_sats: u64,
    /// Exposed stock from the snapshot, the basis from here on.
    pub exact_exposed_sats: u64,
    /// Share of never-revealed scripts that the filter calls revealed.
    pub false_positive_rate: f64,
}

#[derive(Serialize, Deserialize)]
struct Summary {
    totals: Totals,
    checkpoint: Checkpoint,
    month: String,
    months: BTreeMap<String, Month>,
}

pub struct Ledger {
    /// Scripts revealed up to the checkpoint. Never changes.
    old: Bloom,
    /// Scripts revealed since then, kept apart so the old filter's error
    /// rate does not grow.
    recent: Bloom,
    hidden: HiddenMap,
    pub totals: Totals,
    pub checkpoint: Checkpoint,
    month: String,
    pub months: BTreeMap<String, Month>,
}

impl Ledger {
    pub fn new(
        old: Bloom,
        recent_mb: usize,
        expected_hidden: usize,
        months: BTreeMap<String, Month>,
    ) -> Self {
        Self {
            old,
            recent: Bloom::with_megabytes(recent_mb),
            hidden: HiddenMap::with_capacity(expected_hidden),
            totals: Totals::default(),
            checkpoint: Checkpoint::default(),
            month: months.keys().next_back().cloned().unwrap_or_default(),
            months,
        }
    }

    /// Adds one snapshot output. Returns true for the first output of a
    /// never-revealed script that the old filter wrongly calls revealed.
    pub fn add_snapshot_coin(
        &mut self,
        value: u64,
        t: ScriptType,
        target: Option<Target>,
        revealed: bool,
    ) -> bool {
        self.totals.supply_sats += value;
        match (t.exposure(), target) {
            (Exposure::Exposed, _) => self.totals.exposed_by_type_sats += value,
            (Exposure::HashedNeedsHistory, Some(_)) if revealed => {
                self.totals.exposed_by_reuse_sats += value
            }
            (Exposure::HashedNeedsHistory, Some(target)) => {
                self.totals.hidden_sats += value;
                let k = key(target);
                if let Some(b) = self.hidden.get_mut(k) {
                    *b += value;
                } else {
                    self.hidden.insert(k, value);
                    return self.old.contains(k);
                }
            }
            _ => self.totals.other_sats += value,
        }
        false
    }

    /// Call once, after the last `add_snapshot_coin`.
    pub fn finish_checkpoint(
        &mut self,
        height: u32,
        block_hash: String,
        false_positives: u64,
        replayed_exposed_sats: u64,
    ) {
        self.totals.height = height;
        self.totals.block_hash = block_hash;
        self.checkpoint = Checkpoint {
            height,
            month: self.month.clone(),
            replayed_exposed_sats,
            exact_exposed_sats: self.exposed(),
            false_positive_rate: false_positives as f64 / self.hidden.len().max(1) as f64,
        };
        self.close_month();
    }

    /// Exposed stock before the false positive estimate is taken off.
    pub fn exposed(&self) -> u64 {
        self.totals.exposed_by_type_sats + self.totals.exposed_by_reuse_sats
    }

    /// Estimated balance on new scripts wrongly counted as reused: for every
    /// new script recognised as new, p / (1 - p) others were not.
    pub fn false_positive_sats(&self) -> u64 {
        self.false_positives_at(&self.totals)
    }

    pub fn false_positives_at(&self, t: &Totals) -> u64 {
        let p = self.checkpoint.false_positive_rate;
        (t.new_hidden_sats as f64 * p / (1.0 - p)) as u64
    }

    pub fn hidden_scripts(&self) -> usize {
        self.hidden.len()
    }

    pub fn begin_block(&mut self, time: u32) {
        let m = month_of(time);
        if m > self.month {
            self.close_month();
            self.month = m;
        }
        self.totals.date = date_of(time);
    }

    fn close_month(&mut self) {
        let stock = self.exposed();
        self.current().stock_end = stock;
    }

    /// Finishes a block and checks the books.
    pub fn end_block(&mut self, height: u32, block_hash: String) -> Result<()> {
        let t = &self.totals;
        let sum = t.exposed_by_type_sats + t.exposed_by_reuse_sats + t.hidden_sats + t.other_sats;
        ensure!(
            sum == t.supply_sats,
            "block {height}: buckets hold {sum} sats, supply is {}",
            t.supply_sats
        );
        self.totals.height = height;
        self.totals.block_hash = block_hash;
        self.close_month();
        Ok(())
    }

    fn current(&mut self) -> &mut Month {
        self.months.entry(self.month.clone()).or_default()
    }

    fn revealed(&self, k: u64) -> bool {
        self.recent.contains(k) || self.old.contains(k)
    }

    pub fn spend(&mut self, value: u64, t: ScriptType, target: Option<Target>) -> Result<()> {
        take(&mut self.totals.supply_sats, value, "supply")?;
        match (t.exposure(), target) {
            (Exposure::Exposed, _) => {
                take(
                    &mut self.totals.exposed_by_type_sats,
                    value,
                    "exposed by type",
                )?;
                self.current().spent_exposed_type += value;
            }
            (Exposure::HashedNeedsHistory, Some(target)) => {
                let k = key(target);
                if let Some(b) = self.hidden.get_mut(k) {
                    ensure!(*b & !NEW >= value, "spend of {value} sats exceeds balance");
                    *b -= value;
                    let new = *b & NEW != 0;
                    take(&mut self.totals.hidden_sats, value, "hidden")?;
                    if new {
                        take(&mut self.totals.new_hidden_sats, value, "new hidden")?;
                    }
                } else if self.revealed(k) {
                    take(
                        &mut self.totals.exposed_by_reuse_sats,
                        value,
                        "exposed by reuse",
                    )?;
                    self.current().spent_reused += value;
                } else {
                    bail!("spend from a script the ledger has never seen");
                }
            }
            _ => take(&mut self.totals.other_sats, value, "other")?,
        }
        Ok(())
    }

    pub fn reveal(&mut self, target: Target) -> Result<()> {
        let k = key(target);
        if let Some(b) = self.hidden.remove(k) {
            let value = b & !NEW;
            take(&mut self.totals.hidden_sats, value, "hidden")?;
            if b & NEW != 0 {
                take(&mut self.totals.new_hidden_sats, value, "new hidden")?;
            }
            self.totals.exposed_by_reuse_sats += value;
            self.current().revealed_later += value;
        }
        if !self.old.contains(k) {
            self.recent.insert(k);
        }
        Ok(())
    }

    /// `script_len` is needed because oversized scripts, like OP_RETURN, are
    /// unspendable and never enter the UTXO set.
    pub fn create(&mut self, value: u64, t: ScriptType, target: Option<Target>, script_len: usize) {
        if t == ScriptType::OpReturn || script_len > 10_000 {
            return;
        }
        self.totals.supply_sats += value;
        match (t.exposure(), target) {
            (Exposure::Exposed, _) => {
                self.totals.exposed_by_type_sats += value;
                self.current().new_exposed_type += value;
            }
            (Exposure::HashedNeedsHistory, Some(target)) => {
                let k = key(target);
                if let Some(b) = self.hidden.get_mut(k) {
                    *b += value;
                    let new = *b & NEW != 0;
                    self.totals.hidden_sats += value;
                    if new {
                        self.totals.new_hidden_sats += value;
                    }
                } else if self.revealed(k) {
                    self.totals.exposed_by_reuse_sats += value;
                    self.current().new_reused += value;
                } else {
                    self.hidden.insert(k, value | NEW);
                    self.totals.hidden_sats += value;
                    self.totals.new_hidden_sats += value;
                }
            }
            _ => self.totals.other_sats += value,
        }
    }

    pub fn write(&self, w: &mut impl Write) -> Result<()> {
        w.write_all(MAGIC)?;
        let json = serde_json::to_vec(&Summary {
            totals: self.totals.clone(),
            checkpoint: self.checkpoint.clone(),
            month: self.month.clone(),
            months: self.months.clone(),
        })?;
        w.write_all(&(json.len() as u64).to_le_bytes())?;
        w.write_all(&json)?;
        self.old.write(w)?;
        self.recent.write(w)?;
        w.write_all(&(self.hidden.len() as u64).to_le_bytes())?;
        for (k, v) in self.hidden.iter() {
            w.write_all(&k.to_le_bytes())?;
            w.write_all(&v.to_le_bytes())?;
        }
        Ok(())
    }

    pub fn read(r: &mut impl Read) -> Result<Self> {
        let mut magic = [0u8; 8];
        r.read_exact(&mut magic)?;
        ensure!(&magic == MAGIC, "not a ledger file of this qscan version");
        let mut json = vec![0; read_u64(r)? as usize];
        r.read_exact(&mut json)?;
        let s: Summary = serde_json::from_slice(&json)?;
        let old = Bloom::read(r)?;
        let recent = Bloom::read(r)?;
        let n = read_u64(r)? as usize;
        let mut hidden = HiddenMap::with_capacity(n + n / 2);
        for _ in 0..n {
            let k = read_u64(r)?;
            hidden.insert(k, read_u64(r)?);
        }
        ensure!(r.read(&mut [0u8; 1])? == 0, "trailing data in ledger file");
        Ok(Self {
            old,
            recent,
            hidden,
            totals: s.totals,
            checkpoint: s.checkpoint,
            month: s.month,
            months: s.months,
        })
    }
}

fn take(bucket: &mut u64, value: u64, name: &str) -> Result<()> {
    match bucket.checked_sub(value) {
        Some(v) => {
            *bucket = v;
            Ok(())
        }
        None => bail!("{name} would go negative"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::classify::Space;

    const T: ScriptType = ScriptType::P2wpkh;

    fn kh(p: u64) -> Option<Target> {
        Some(Target {
            space: Space::KeyHash,
            prefix: p,
        })
    }

    /// 100 on a hidden script, 50 on a reused one, 30 Taproot, 5 other.
    fn ledger() -> Ledger {
        let mut old = Bloom::with_megabytes(1);
        old.insert(key(kh(2).unwrap()));
        let mut l = Ledger::new(old, 1, 100, BTreeMap::new());
        assert!(!l.add_snapshot_coin(60, T, kh(1), false));
        assert!(!l.add_snapshot_coin(40, T, kh(1), false));
        assert!(!l.add_snapshot_coin(50, T, kh(2), true));
        assert!(!l.add_snapshot_coin(30, ScriptType::P2tr, None, false));
        assert!(!l.add_snapshot_coin(5, ScriptType::NonStandard, None, false));
        l.finish_checkpoint(10, "base".into(), 0, 85);
        l
    }

    #[test]
    fn checkpoint_totals() {
        let l = ledger();
        assert_eq!(l.exposed(), 80);
        assert_eq!(l.totals.supply_sats, 185);
        assert_eq!(l.totals.hidden_sats, 100);
        assert_eq!(l.checkpoint.exact_exposed_sats, 80);
        assert_eq!(l.checkpoint.replayed_exposed_sats, 85);
    }

    #[test]
    fn partial_spend_exposes_the_rest() {
        let mut l = ledger();
        l.begin_block(1_800_000_000);
        // Spend 60 of 100 from script 1; 20 back to it, 35 to a new script,
        // 5 burned in OP_RETURN.
        l.spend(60, T, kh(1)).unwrap();
        l.reveal(kh(1).unwrap()).unwrap();
        l.create(20, T, kh(1), 22);
        l.create(35, T, kh(3), 22);
        l.create(5, ScriptType::OpReturn, None, 10);
        l.end_block(11, "h".into()).unwrap();
        assert_eq!(l.totals.supply_sats, 180);
        assert_eq!(l.totals.exposed_by_reuse_sats, 50 + 40 + 20);
        assert_eq!(l.totals.hidden_sats, 35);
        assert_eq!(l.totals.new_hidden_sats, 35);
        let m = l.months.values().next_back().unwrap();
        assert_eq!((m.revealed_later, m.new_reused), (40, 20));
        assert_eq!(m.stock_end, 140);

        // The new script is emptied: nothing is left to expose.
        l.spend(35, T, kh(3)).unwrap();
        l.reveal(kh(3).unwrap()).unwrap();
        l.end_block(12, "i".into()).unwrap();
        assert_eq!((l.totals.hidden_sats, l.totals.new_hidden_sats), (0, 0));
        // Paying it again counts as reuse, through the recent filter.
        l.create(7, T, kh(3), 22);
        assert_eq!(l.totals.exposed_by_reuse_sats, 117);
    }

    #[test]
    fn unknown_or_excess_spends_are_errors() {
        assert!(ledger().spend(1, T, kh(99)).is_err());
        assert!(ledger().spend(101, T, kh(1)).is_err());
        assert!(ledger().spend(31, ScriptType::P2tr, None).is_err());
    }

    #[test]
    fn false_positive_estimate() {
        let mut l = ledger();
        l.checkpoint.false_positive_rate = 0.02;
        l.create(9_800, T, kh(3), 22);
        assert_eq!(l.false_positive_sats(), 200);
    }

    #[test]
    fn roundtrip() {
        let mut l = ledger();
        l.begin_block(1_800_000_000);
        l.create(35, T, kh(3), 22);
        l.reveal(kh(4).unwrap()).unwrap();
        l.end_block(11, "h".into()).unwrap();
        let mut buf = Vec::new();
        l.write(&mut buf).unwrap();
        let mut back = Ledger::read(&mut &buf[..]).unwrap();
        assert_eq!(back.totals, l.totals);
        assert_eq!(back.checkpoint, l.checkpoint);
        assert_eq!(back.months, l.months);
        back.spend(35, T, kh(3)).unwrap();
        assert_eq!(back.totals.new_hidden_sats, 0);
        back.create(1, T, kh(4), 22);
        assert_eq!(back.totals.exposed_by_reuse_sats, 51);
        buf.push(0);
        assert!(Ledger::read(&mut &buf[..]).is_err());
    }
}
