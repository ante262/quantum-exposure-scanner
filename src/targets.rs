//! The set of hashed UTXOs to watch for, with a "revealed" bit per entry.
//!
//! Entries are 8-byte hash prefixes. With ~10^8 entries and ~10^10 lookups the
//! expected number of false matches is below 0.1, which is negligible for
//! aggregate statistics.

use crate::classify::{Space, Target, SPACES};
use crate::history::{read_words, write_words};
use anyhow::{ensure, Result};
use std::io::{Read, Write};

const BUCKET_BITS: u32 = 20;

#[derive(Default)]
struct SpaceSet {
    keys: Vec<u64>,
    /// `index[b]..index[b + 1]` is the range of keys whose top bits equal `b`.
    index: Vec<u32>,
    revealed: Vec<u64>,
}

impl SpaceSet {
    fn finish(&mut self) {
        self.keys.sort_unstable();
        self.keys.dedup();
        self.keys.shrink_to_fit();
        let buckets = 1usize << BUCKET_BITS;
        self.index = vec![0; buckets + 1];
        let mut b = 0;
        for (i, k) in self.keys.iter().enumerate() {
            let kb = (k >> (64 - BUCKET_BITS)) as usize;
            while b <= kb {
                self.index[b] = i as u32;
                b += 1;
            }
        }
        while b <= buckets {
            self.index[b] = self.keys.len() as u32;
            b += 1;
        }
        self.revealed = vec![0; self.keys.len().div_ceil(64)];
    }

    fn find(&self, k: u64) -> Option<usize> {
        let b = (k >> (64 - BUCKET_BITS)) as usize;
        let (lo, hi) = (self.index[b] as usize, self.index[b + 1] as usize);
        self.keys[lo..hi].binary_search(&k).ok().map(|i| lo + i)
    }
}

#[derive(Default)]
pub struct Targets {
    sets: [SpaceSet; 3],
    pub hits: u64,
}

impl Targets {
    pub fn push(&mut self, t: Target) {
        self.sets[t.space as usize].keys.push(t.prefix);
    }

    /// Sorts, deduplicates and indexes. Call once after all `push`es.
    pub fn finish(&mut self) {
        for s in &mut self.sets {
            s.finish();
        }
    }

    pub fn len(&self, space: Space) -> usize {
        self.sets[space as usize].keys.len()
    }

    /// Marks a revealed hash. Returns true if it is a watched target.
    pub fn reveal(&mut self, space: Space, prefix: u64) -> bool {
        let s = &mut self.sets[space as usize];
        match s.find(prefix) {
            Some(i) => {
                let (w, bit) = (i / 64, 1u64 << (i % 64));
                if s.revealed[w] & bit == 0 {
                    s.revealed[w] |= bit;
                    self.hits += 1;
                }
                true
            }
            None => false,
        }
    }

    pub fn is_revealed(&self, t: Target) -> bool {
        let s = &self.sets[t.space as usize];
        s.find(t.prefix)
            .is_some_and(|i| s.revealed[i / 64] & (1 << (i % 64)) != 0)
    }

    pub fn write(&self, w: &mut impl Write) -> Result<()> {
        w.write_all(&self.hits.to_le_bytes())?;
        for s in &self.sets {
            w.write_all(&(s.keys.len() as u64).to_le_bytes())?;
            write_words(w, &s.revealed)?;
        }
        Ok(())
    }

    pub fn read(&mut self, r: &mut impl Read) -> Result<()> {
        let mut b8 = [0u8; 8];
        r.read_exact(&mut b8)?;
        self.hits = u64::from_le_bytes(b8);
        for (s, space) in self.sets.iter_mut().zip(SPACES) {
            r.read_exact(&mut b8)?;
            ensure!(
                u64::from_le_bytes(b8) == s.keys.len() as u64,
                "state file does not match snapshot ({space:?} count differs)"
            );
            read_words(r, &mut s.revealed)?;
        }
        Ok(())
    }

    pub fn bytes(&self) -> usize {
        self.sets
            .iter()
            .map(|s| s.keys.len() * 8 + s.index.len() * 4 + s.revealed.len() * 8)
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(space: Space, prefix: u64) -> Target {
        Target { space, prefix }
    }

    fn sample() -> Targets {
        let mut ts = Targets::default();
        for p in [5, u64::MAX, 1 << 63, 5, 42, 0] {
            ts.push(t(Space::KeyHash, p));
        }
        ts.push(t(Space::WitnessScriptHash, 42));
        ts.finish();
        ts
    }

    #[test]
    fn find_and_reveal() {
        let mut ts = sample();
        assert_eq!(ts.len(Space::KeyHash), 5);
        assert_eq!(ts.len(Space::ScriptHash), 0);
        assert!(ts.reveal(Space::KeyHash, u64::MAX));
        assert!(ts.reveal(Space::KeyHash, 0));
        assert!(ts.reveal(Space::KeyHash, 0));
        assert!(!ts.reveal(Space::KeyHash, 6));
        assert!(!ts.reveal(Space::ScriptHash, 42));
        assert_eq!(ts.hits, 2);
        assert!(ts.is_revealed(t(Space::KeyHash, 0)));
        assert!(!ts.is_revealed(t(Space::KeyHash, 42)));
        assert!(!ts.is_revealed(t(Space::WitnessScriptHash, 42)));
    }

    #[test]
    fn state_roundtrip() {
        let mut a = sample();
        a.reveal(Space::KeyHash, 1 << 63);
        a.reveal(Space::WitnessScriptHash, 42);
        let mut buf = Vec::new();
        a.write(&mut buf).unwrap();

        let mut b = sample();
        b.read(&mut buf.as_slice()).unwrap();
        assert_eq!(b.hits, 2);
        assert!(b.is_revealed(t(Space::KeyHash, 1 << 63)));
        assert!(b.is_revealed(t(Space::WitnessScriptHash, 42)));
        assert!(!b.is_revealed(t(Space::KeyHash, 5)));

        let mut other = Targets::default();
        other.push(t(Space::KeyHash, 1));
        other.finish();
        assert!(other.read(&mut buf.as_slice()).is_err());
    }
}
