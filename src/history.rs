//! Exposure accounting over the whole chain, month by month.
//!
//! Walking blocks in order, every satoshi of a key-bearing output is in one
//! of two states:
//! - exposed: its public key (or script) is visible on chain, or
//! - hidden: only a hash is visible and nobody has spent from it yet.
//!
//! Hidden balances are kept per script hash. The first spend from a script
//! reveals it, and whatever is still left on it becomes exposed at that
//! moment ("revealed later"). Every script hash ever revealed goes into a
//! Bloom filter, so later payments to it count as exposed on arrival.
//! A Bloom false positive makes a fresh output count as exposed; the rate is
//! estimated and reported, and the final stock is checked against the
//! snapshot.

use crate::classify::{Exposure, ScriptType, Target};
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{Read, Write};

/// Satoshi flows within one calendar month (UTC, by block time).
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq)]
pub struct Month {
    /// Paid to P2PK, bare multisig or Taproot.
    pub new_exposed_type: u64,
    /// Paid to a hashed script whose key was already revealed.
    pub new_reused: u64,
    /// Hidden balance that became exposed when its script was first spent from.
    pub revealed_later: u64,
    /// Spent from P2PK, bare multisig or Taproot.
    pub spent_exposed_type: u64,
    /// Spent from a hashed script that was revealed before this transaction.
    pub spent_reused: u64,
    /// Exposed stock at the end of the month.
    pub stock_end: u64,
}

/// Compact open-addressing map from hash prefix to satoshis (16 bytes per
/// slot, no per-entry overhead). Keys are not always random: data stuffed
/// into fake hashes (ASCII text, zeros) shares long prefixes, so slots are
/// chosen from a mixed key. 0 marks an empty slot, so key 0 is stored as 1
/// (a negligible extra collision).
pub struct HiddenMap {
    slots: Vec<(u64, u64)>,
    len: usize,
}

const MAX_LOAD: f64 = 0.85;

impl HiddenMap {
    pub fn with_capacity(n: usize) -> Self {
        let slots = ((n as f64 / MAX_LOAD) as usize).max(16);
        Self {
            slots: vec![(0, 0); slots],
            len: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    fn fix(k: u64) -> u64 {
        k.max(1)
    }

    /// Entries this map holds before it grows.
    pub fn capacity(&self) -> usize {
        (self.slots.len() as f64 * MAX_LOAD) as usize
    }

    fn home(&self, k: u64) -> usize {
        ((splitmix(k) as u128 * self.slots.len() as u128) >> 64) as usize
    }

    fn next(&self, i: usize) -> usize {
        if i + 1 == self.slots.len() {
            0
        } else {
            i + 1
        }
    }

    fn find(&self, k: u64) -> Result<usize, usize> {
        let mut i = self.home(k);
        loop {
            match self.slots[i].0 {
                0 => return Err(i),
                x if x == k => return Ok(i),
                _ => i = self.next(i),
            }
        }
    }

    pub fn get_mut(&mut self, k: u64) -> Option<&mut u64> {
        let k = Self::fix(k);
        self.find(k).ok().map(|i| &mut self.slots[i].1)
    }

    pub fn insert(&mut self, k: u64, v: u64) {
        let k = Self::fix(k);
        match self.find(k) {
            Ok(i) => self.slots[i].1 = v,
            Err(i) => {
                self.slots[i] = (k, v);
                self.len += 1;
                if self.len as f64 > self.slots.len() as f64 * MAX_LOAD {
                    self.grow();
                }
            }
        }
    }

    fn grow(&mut self) {
        let old = std::mem::take(&mut self.slots);
        *self = Self::with_capacity(self.len * 2);
        for (k, v) in old.into_iter().filter(|e| e.0 != 0) {
            let i = self.find(k).unwrap_err();
            self.slots[i] = (k, v);
            self.len += 1;
        }
    }

    /// Removes with backward-shift deletion, so lookups never need tombstones.
    pub fn remove(&mut self, k: u64) -> Option<u64> {
        let k = Self::fix(k);
        let mut hole = self.find(k).ok()?;
        let v = self.slots[hole].1;
        self.len -= 1;
        let mut j = self.next(hole);
        while self.slots[j].0 != 0 {
            let h = self.home(self.slots[j].0);
            // Move j into the hole unless its home lies cyclically in (hole, j].
            let stays = if hole <= j {
                hole < h && h <= j
            } else {
                hole < h || h <= j
            };
            if !stays {
                self.slots[hole] = self.slots[j];
                hole = j;
            }
            j = self.next(j);
        }
        self.slots[hole] = (0, 0);
        Some(v)
    }

    pub fn iter(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.slots.iter().copied().filter(|e| e.0 != 0)
    }

    pub fn bytes(&self) -> usize {
        self.slots.len() * 16
    }
}

pub(crate) fn key(t: Target) -> u64 {
    t.prefix ^ (t.space as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
}

fn splitmix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

const BLOOM_K: usize = 8;

/// Blocked Bloom filter: all bits of a key live in one 512-bit cache line,
/// so a lookup costs one memory access.
pub struct Bloom {
    words: Vec<u64>,
    pub inserted: u64,
}

impl Bloom {
    pub fn with_megabytes(mb: usize) -> Self {
        let blocks = (mb * 1024 * 1024 / 64).max(1);
        Self {
            words: vec![0; blocks * 8],
            inserted: 0,
        }
    }

    fn bits(&self, k: u64) -> (usize, [u16; BLOOM_K]) {
        let h = splitmix(k);
        let blocks = (self.words.len() / 8) as u128;
        let block = ((h as u128 * blocks) >> 64) as usize;
        let (mut a, mut b) = (splitmix(h), splitmix(h ^ 0x5555_5555_5555_5555));
        let mut pos = [0u16; BLOOM_K];
        for (i, p) in pos.iter_mut().enumerate() {
            let src = if i < 4 { &mut a } else { &mut b };
            *p = (*src & 511) as u16;
            *src >>= 9;
        }
        (block * 8, pos)
    }

    pub fn contains(&self, k: u64) -> bool {
        let (base, pos) = self.bits(k);
        pos.iter()
            .all(|&p| self.words[base + p as usize / 64] & (1 << (p % 64)) != 0)
    }

    pub fn insert(&mut self, k: u64) {
        let (base, pos) = self.bits(k);
        let mut new = false;
        for p in pos {
            let w = &mut self.words[base + p as usize / 64];
            let bit = 1 << (p % 64);
            new |= *w & bit == 0;
            *w |= bit;
        }
        self.inserted += new as u64;
    }

    pub fn bytes(&self) -> usize {
        self.words.len() * 8
    }

    pub fn write(&self, w: &mut impl Write) -> Result<()> {
        w.write_all(&(self.words.len() as u64).to_le_bytes())?;
        w.write_all(&self.inserted.to_le_bytes())?;
        write_words(w, &self.words)
    }

    pub fn read(r: &mut impl Read) -> Result<Self> {
        let words = read_u64(r)? as usize;
        let inserted = read_u64(r)?;
        ensure!(
            words > 0 && words.is_multiple_of(8),
            "bad Bloom filter size {words}"
        );
        let mut b = Self {
            words: vec![0; words],
            inserted,
        };
        read_words(r, &mut b.words)?;
        Ok(b)
    }

    /// Estimated false positive rate. Blocked filters do a bit worse than the
    /// classic formula; the per-block load is Poisson, so average over it.
    pub fn false_positive_rate(&self) -> f64 {
        let blocks = (self.words.len() / 8) as f64;
        let lambda = self.inserted as f64 / blocks;
        let k = BLOOM_K as f64;
        let (mut p, mut prob) = (0.0, (-lambda).exp());
        for n in 0..2000 {
            if n > 0 {
                prob *= lambda / n as f64;
            }
            p += prob * (1.0 - (-(k * n as f64) / 512.0).exp()).powf(k);
            if n as f64 > lambda * 3.0 + 50.0 {
                break;
            }
        }
        p
    }
}

#[derive(Serialize, Deserialize, Default)]
struct Summary {
    stock: u64,
    anomalies: u64,
    month: String,
    current: Month,
    months: BTreeMap<String, Month>,
}

pub struct History {
    bloom: Bloom,
    hidden: HiddenMap,
    stock: u64,
    /// Spends that did not match the accounting (prefix collisions, or bugs).
    pub anomalies: u64,
    month: String,
    current: Month,
    months: BTreeMap<String, Month>,
}

impl History {
    /// `expected_hidden`: rough number of never-spent funded scripts, to size
    /// the balance table once instead of growing it.
    pub fn new(bloom_mb: usize, expected_hidden: usize) -> Self {
        Self {
            bloom: Bloom::with_megabytes(bloom_mb),
            hidden: HiddenMap::with_capacity(expected_hidden),
            stock: 0,
            anomalies: 0,
            month: String::new(),
            current: Month::default(),
            months: BTreeMap::new(),
        }
    }

    pub fn stock(&self) -> u64 {
        self.stock
    }

    pub fn bloom(&self) -> &Bloom {
        &self.bloom
    }

    /// Keeps the filter and the monthly flows, drops the balance table.
    pub fn into_bloom_and_months(self) -> (Bloom, BTreeMap<String, Month>) {
        let months = self.months();
        (self.bloom, months)
    }

    pub fn hidden_scripts(&self) -> usize {
        self.hidden.len()
    }

    pub fn hidden_bytes(&self) -> usize {
        self.hidden.bytes()
    }

    /// Starts a block. Months never go backwards, even though block
    /// timestamps can.
    pub fn begin_block(&mut self, time: u32) {
        let m = month_of(time);
        if m > self.month {
            if !self.month.is_empty() {
                self.current.stock_end = self.stock;
                let done = std::mem::take(&mut self.current);
                self.months.insert(std::mem::take(&mut self.month), done);
            }
            self.month = m;
        }
    }

    /// All months so far, the current one included.
    pub fn months(&self) -> BTreeMap<String, Month> {
        let mut all = self.months.clone();
        if !self.month.is_empty() {
            let mut cur = self.current.clone();
            cur.stock_end = self.stock;
            all.insert(self.month.clone(), cur);
        }
        all
    }

    fn sub_stock(&mut self, v: u64) {
        if v > self.stock {
            self.anomalies += 1;
        }
        self.stock = self.stock.saturating_sub(v);
    }

    /// An output being spent. Call for all inputs of a transaction before
    /// `reveal`, so a transaction does not expose its own inputs.
    pub fn spend(&mut self, value: u64, t: ScriptType, target: Option<Target>) {
        match (t.exposure(), target) {
            (Exposure::Exposed, _) => {
                self.sub_stock(value);
                self.current.spent_exposed_type += value;
            }
            (Exposure::HashedNeedsHistory, Some(target)) => {
                let k = key(target);
                if let Some(b) = self.hidden.get_mut(k) {
                    if *b < value {
                        self.anomalies += 1;
                    }
                    *b = b.saturating_sub(value);
                } else if self.bloom.contains(k) {
                    self.sub_stock(value);
                    self.current.spent_reused += value;
                } else {
                    self.anomalies += 1;
                }
            }
            _ => {}
        }
    }

    /// A key hash or script hash became visible on chain.
    pub fn reveal(&mut self, target: Target) {
        let k = key(target);
        self.bloom.insert(k);
        if let Some(b) = self.hidden.remove(k) {
            self.stock += b;
            self.current.revealed_later += b;
        }
    }

    /// A new output. Call after the transaction's `reveal`s, so change sent
    /// back to the address being spent from counts as exposed.
    pub fn create(&mut self, value: u64, t: ScriptType, target: Option<Target>) {
        match (t.exposure(), target) {
            (Exposure::Exposed, _) => {
                self.stock += value;
                self.current.new_exposed_type += value;
            }
            (Exposure::HashedNeedsHistory, Some(target)) => {
                let k = key(target);
                if let Some(b) = self.hidden.get_mut(k) {
                    *b += value;
                } else if self.bloom.contains(k) {
                    self.stock += value;
                    self.current.new_reused += value;
                } else {
                    self.hidden.insert(k, value);
                }
            }
            _ => {}
        }
    }

    pub fn write(&self, w: &mut impl Write) -> Result<()> {
        let summary = Summary {
            stock: self.stock,
            anomalies: self.anomalies,
            month: self.month.clone(),
            current: self.current.clone(),
            months: self.months.clone(),
        };
        let json = serde_json::to_vec(&summary)?;
        w.write_all(&(json.len() as u64).to_le_bytes())?;
        w.write_all(&json)?;

        w.write_all(&(self.bloom.words.len() as u64).to_le_bytes())?;
        w.write_all(&self.bloom.inserted.to_le_bytes())?;
        write_words(w, &self.bloom.words)?;

        w.write_all(&(self.hidden.len() as u64).to_le_bytes())?;
        let mut buf = Vec::with_capacity(1 << 20);
        for (k, v) in self.hidden.iter() {
            buf.extend(k.to_le_bytes());
            buf.extend(v.to_le_bytes());
            if buf.len() >= 1 << 20 {
                w.write_all(&buf)?;
                buf.clear();
            }
        }
        w.write_all(&buf)?;
        Ok(())
    }

    pub fn read(&mut self, r: &mut impl Read) -> Result<()> {
        let len = read_u64(r)? as usize;
        let mut json = vec![0; len];
        r.read_exact(&mut json)?;
        let s: Summary = serde_json::from_slice(&json)?;
        (
            self.stock,
            self.anomalies,
            self.month,
            self.current,
            self.months,
        ) = (s.stock, s.anomalies, s.month, s.current, s.months);

        let words = read_u64(r)? as usize;
        ensure!(
            words == self.bloom.words.len(),
            "saved state used --bloom-mb {}; use the same value to resume",
            words * 8 / (1024 * 1024)
        );
        self.bloom.inserted = read_u64(r)?;
        read_words(r, &mut self.bloom.words)?;

        let n = read_u64(r)? as usize;
        // Keep the table sized for the whole scan: a table refilled to its
        // maximum load would probe long chains until it grows.
        if n > self.hidden.capacity() / 2 {
            self.hidden = HiddenMap::with_capacity(2 * n);
        }
        let mut pair = [0u8; 16];
        for _ in 0..n {
            r.read_exact(&mut pair)?;
            self.hidden.insert(
                u64::from_le_bytes(pair[..8].try_into()?),
                u64::from_le_bytes(pair[8..].try_into()?),
            );
        }
        Ok(())
    }
}

pub(crate) fn read_u64(r: &mut impl Read) -> Result<u64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}

pub fn write_words(w: &mut impl Write, words: &[u64]) -> Result<()> {
    for chunk in words.chunks(1 << 17) {
        let bytes: Vec<u8> = chunk.iter().flat_map(|x| x.to_le_bytes()).collect();
        w.write_all(&bytes)?;
    }
    Ok(())
}

pub fn read_words(r: &mut impl Read, words: &mut [u64]) -> Result<()> {
    let mut buf = vec![0u8; 1 << 20];
    for chunk in words.chunks_mut(1 << 17) {
        let bytes = &mut buf[..chunk.len() * 8];
        r.read_exact(bytes)?;
        for (w, b) in chunk.iter_mut().zip(bytes.as_chunks::<8>().0) {
            *w = u64::from_le_bytes(*b);
        }
    }
    Ok(())
}

/// "YYYY-MM" for a Unix timestamp (UTC).
pub fn month_of(unix: u32) -> String {
    let (y, m, _) = civil(unix);
    format!("{y:04}-{m:02}")
}

/// "YYYY-MM-DD" for a Unix timestamp (UTC).
pub fn date_of(unix: u32) -> String {
    let (y, m, d) = civil(unix);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Howard Hinnant's civil_from_days.
fn civil(unix: u32) -> (i64, i64, i64) {
    let z = unix as i64 / 86_400 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + (m <= 2) as i64;
    (y, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::classify::Space;

    fn kh(p: u64) -> Option<Target> {
        Some(Target {
            space: Space::KeyHash,
            prefix: p,
        })
    }

    #[test]
    fn hidden_map_matches_std_hashmap() {
        let mut m = HiddenMap::with_capacity(8); // forces growth
        let mut reference = std::collections::HashMap::new();
        let mut x = 1u64;
        for step in 0..200_000u64 {
            x = splitmix(x);
            // Small key space so inserts, updates and removals collide often.
            let k = if step % 7 == 0 { 0 } else { x % 5_000 } << 52 | (x % 5_000);
            match x % 3 {
                0 => {
                    m.insert(k, step);
                    reference.insert(k.max(1), step);
                }
                1 => assert_eq!(m.remove(k), reference.remove(&k.max(1))),
                _ => assert_eq!(m.get_mut(k).copied(), reference.get(&k.max(1)).copied()),
            }
            assert_eq!(m.len(), reference.len());
        }
        let mut a: Vec<_> = m.iter().collect();
        let mut b: Vec<_> = reference.into_iter().collect();
        a.sort();
        b.sort();
        assert_eq!(a, b);
    }

    #[test]
    fn hidden_map_spreads_clustered_keys() {
        // Fake hashes holding ASCII text share their high bytes.
        let mut m = HiddenMap::with_capacity(200_000);
        for i in 0..100_000u64 {
            m.insert(0x2020_2020_0000_0000 | i, i);
        }
        let mut longest = 0;
        let mut run = 0;
        for &(k, _) in &m.slots {
            run = if k != 0 { run + 1 } else { 0 };
            longest = longest.max(run);
        }
        assert!(longest < 100, "probe cluster of {longest} slots");
        for i in 0..100_000u64 {
            assert_eq!(m.remove(0x2020_2020_0000_0000 | i), Some(i));
        }
        assert_eq!(m.len(), 0);
    }

    #[test]
    fn months() {
        assert_eq!(month_of(1231006505), "2009-01"); // genesis
        assert_eq!(date_of(1231006505), "2009-01-03");
        assert_eq!(date_of(1709251199), "2024-02-29");
        assert_eq!(month_of(1_704_067_199), "2023-12");
        assert_eq!(month_of(1_704_067_200), "2024-01");
        assert_eq!(month_of(1_709_164_800), "2024-02"); // 2024-02-29
        assert_eq!(month_of(0), "1970-01");
    }

    #[test]
    fn bloom_has_no_false_negatives_and_few_false_positives() {
        let mut b = Bloom::with_megabytes(1);
        let n = 500_000u64; // ~16.8 bits per key
        for i in 0..n {
            b.insert(splitmix(i));
        }
        assert!((0..n).all(|i| b.contains(splitmix(i))));
        let fp = (n..n + 200_000)
            .filter(|&i| b.contains(splitmix(i)))
            .count();
        let measured = fp as f64 / 200_000.0;
        let est = b.false_positive_rate();
        assert!(measured < 0.01, "fp {measured}");
        assert!(
            (measured - est).abs() < est * 0.5 + 0.0005,
            "measured {measured}, est {est}"
        );
    }

    #[test]
    fn reuse_lifecycle() {
        use ScriptType::*;
        let mut h = History::new(1, 16);
        h.begin_block(1_700_000_000); // 2023-11

        // Two payments to a fresh address: hidden.
        h.create(100, P2pkh, kh(7));
        h.create(50, P2wpkh, kh(7)); // same key hash
        assert_eq!(h.stock(), 0);

        // Spend the 100: the remaining 50 becomes exposed.
        h.spend(100, P2pkh, kh(7));
        h.reveal(kh(7).unwrap());
        assert_eq!(h.stock(), 50);

        // A new payment to it is exposed on arrival.
        h.create(30, P2pkh, kh(7));
        assert_eq!(h.stock(), 80);

        // Taproot is exposed from the start.
        h.create(10, P2tr, None);
        assert_eq!(h.stock(), 90);

        h.begin_block(1_702_000_000); // 2023-12
        h.spend(50, P2wpkh, kh(7));
        h.spend(10, P2tr, None);
        assert_eq!(h.stock(), 30);
        // Unrelated fresh address: stays hidden.
        h.create(1_000, P2pkh, kh(8));
        assert_eq!(h.stock(), 30);
        assert_eq!(h.anomalies, 0);

        let m = h.months();
        assert_eq!(
            m["2023-11"],
            Month {
                new_exposed_type: 10,
                new_reused: 30,
                revealed_later: 50,
                stock_end: 90,
                ..Default::default()
            }
        );
        assert_eq!(m["2023-12"].spent_reused, 50);
        assert_eq!(m["2023-12"].spent_exposed_type, 10);
        assert_eq!(m["2023-12"].stock_end, 30);

        // Months do not go backwards on an earlier timestamp.
        h.begin_block(1_700_000_000);
        assert_eq!(h.months().len(), 2);
    }

    #[test]
    fn unknown_spend_is_an_anomaly() {
        let mut h = History::new(1, 16);
        h.begin_block(1_700_000_000);
        h.spend(5, ScriptType::P2sh, kh(1));
        assert_eq!(h.anomalies, 1);
    }

    #[test]
    fn state_roundtrip() {
        let mut h = History::new(1, 16);
        h.begin_block(1_700_000_000);
        h.create(100, ScriptType::P2pkh, kh(1));
        h.create(5, ScriptType::P2pkh, kh(2));
        h.spend(5, ScriptType::P2pkh, kh(2));
        h.reveal(kh(2).unwrap());
        h.create(7, ScriptType::P2tr, None);
        let mut buf = Vec::new();
        h.write(&mut buf).unwrap();

        let mut g = History::new(1, 16);
        g.read(&mut buf.as_slice()).unwrap();
        assert_eq!(g.stock(), 7);
        assert_eq!(g.months(), h.months());
        assert_eq!(g.hidden_scripts(), 1);
        g.create(1, ScriptType::P2pkh, kh(2)); // still known as revealed
        assert_eq!(g.stock(), 8);

        assert!(History::new(2, 16).read(&mut buf.as_slice()).is_err());
    }
}
