//! The set of hashed UTXOs to watch for, with a "revealed" bit per entry.
//!
//! Entries are 8-byte hash prefixes. With ~10^8 entries and ~10^10 lookups the
//! expected number of false matches is below 0.1, which is negligible for
//! aggregate statistics.

use crate::classify::{Space, Target, SPACES};
use anyhow::{ensure, Result};
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;

const BUCKET_BITS: u32 = 20;
const STATE_MAGIC: &[u8; 8] = b"qscanst1";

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

    /// Saves scan progress. Written to a temp file first so a crash never
    /// leaves a half-written state.
    pub fn save_state(&self, path: &Path, base_hash: &str, next_height: u32) -> Result<()> {
        let tmp = path.with_extension("tmp");
        {
            let mut w = BufWriter::new(File::create(&tmp)?);
            w.write_all(STATE_MAGIC)?;
            w.write_all(base_hash.as_bytes())?;
            w.write_all(&next_height.to_le_bytes())?;
            w.write_all(&self.hits.to_le_bytes())?;
            for s in &self.sets {
                w.write_all(&(s.keys.len() as u64).to_le_bytes())?;
                for word in &s.revealed {
                    w.write_all(&word.to_le_bytes())?;
                }
            }
            w.into_inner()?.sync_all()?;
        }
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    /// Restores progress saved by `save_state`. Returns the next height to scan.
    pub fn load_state(&mut self, path: &Path, base_hash: &str) -> Result<u32> {
        let mut r = BufReader::new(File::open(path)?);
        let mut magic = [0u8; 8];
        r.read_exact(&mut magic)?;
        ensure!(
            &magic == STATE_MAGIC,
            "{} is not a qscan state file",
            path.display()
        );
        let mut hash = vec![0u8; base_hash.len()];
        r.read_exact(&mut hash)?;
        ensure!(
            hash == base_hash.as_bytes(),
            "state file belongs to a different snapshot; delete {} to start over",
            path.display()
        );
        let mut b4 = [0u8; 4];
        let mut b8 = [0u8; 8];
        r.read_exact(&mut b4)?;
        let next = u32::from_le_bytes(b4);
        r.read_exact(&mut b8)?;
        self.hits = u64::from_le_bytes(b8);
        for (s, space) in self.sets.iter_mut().zip(SPACES) {
            r.read_exact(&mut b8)?;
            ensure!(
                u64::from_le_bytes(b8) == s.keys.len() as u64,
                "state file does not match snapshot ({space:?} count differs)"
            );
            for word in &mut s.revealed {
                r.read_exact(&mut b8)?;
                *word = u64::from_le_bytes(b8);
            }
        }
        ensure!(r.read(&mut [0u8; 1])? == 0, "trailing data in state file");
        Ok(next)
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
        let dir = std::env::temp_dir().join(format!("qscan-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.bin");

        let mut a = sample();
        a.reveal(Space::KeyHash, 1 << 63);
        a.reveal(Space::WitnessScriptHash, 42);
        a.save_state(&path, "abc", 1234).unwrap();

        let mut b = sample();
        assert_eq!(b.load_state(&path, "abc").unwrap(), 1234);
        assert_eq!(b.hits, 2);
        assert!(b.is_revealed(t(Space::KeyHash, 1 << 63)));
        assert!(b.is_revealed(t(Space::WitnessScriptHash, 42)));
        assert!(!b.is_revealed(t(Space::KeyHash, 5)));

        assert!(sample().load_state(&path, "xyz").is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
