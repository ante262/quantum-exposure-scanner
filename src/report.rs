use crate::classify::{Exposure, ScriptType};
use crate::snapshot::{Coin, Header};
use serde::Serialize;
use std::collections::BTreeMap;

const SATS_PER_BTC: f64 = 100_000_000.0;

#[derive(Debug, Default, Clone, Copy, Serialize)]
pub struct Bucket {
    pub outputs: u64,
    pub sats: u64,
}

impl Bucket {
    fn add(&mut self, sats: u64) {
        self.outputs += 1;
        self.sats += sats;
    }
}

#[derive(Debug, Default, Serialize)]
pub struct Report {
    pub network: Option<&'static str>,
    pub base_block_hash: String,
    pub total: Bucket,
    pub by_type: BTreeMap<ScriptType, Bucket>,
    pub by_exposure: BTreeMap<Exposure, Bucket>,
    /// Exposed sats by 50k-block era of the output's creation height.
    pub exposed_by_era: BTreeMap<u32, Bucket>,
    /// True when address reuse was detected from the full chain history.
    pub history_scanned: bool,
}

impl Report {
    pub fn new(h: &Header) -> Self {
        Self {
            network: h.network,
            base_block_hash: h.base_block_hash.clone(),
            ..Default::default()
        }
    }

    pub fn add(&mut self, c: &Coin, reused: bool) {
        let exposure = if reused {
            Exposure::ExposedByReuse
        } else {
            c.script_type.exposure()
        };
        self.total.add(c.amount);
        self.by_type.entry(c.script_type).or_default().add(c.amount);
        self.by_exposure.entry(exposure).or_default().add(c.amount);
        if matches!(exposure, Exposure::Exposed | Exposure::ExposedByReuse) {
            self.exposed_by_era
                .entry(c.height / 50_000 * 50_000)
                .or_default()
                .add(c.amount);
        }
    }

    pub fn print(&self) {
        println!(
            "Network:    {}",
            self.network.unwrap_or("unknown (legacy snapshot)")
        );
        println!("Base block: {}", self.base_block_hash);
        println!(
            "UTXOs:      {}  ({:.2} BTC)\n",
            self.total.outputs,
            btc(self.total.sats)
        );

        println!(
            "{:<28} {:>14} {:>18} {:>8}",
            "Exposure", "UTXOs", "BTC", "% BTC"
        );
        for (e, b) in &self.by_exposure {
            self.row(e.label(), b);
        }

        println!(
            "\n{:<28} {:>14} {:>18} {:>8}",
            "Script type", "UTXOs", "BTC", "% BTC"
        );
        let mut types: Vec<_> = self.by_type.iter().collect();
        types.sort_by_key(|(_, b)| std::cmp::Reverse(b.sats));
        for (t, b) in types {
            self.row(t.label(), b);
        }

        println!("\nExposed BTC by creation height:");
        for (era, b) in &self.exposed_by_era {
            let label = format!("{}–{}", era, era + 49_999);
            self.row(&label, b);
        }
        if self.history_scanned {
            return;
        }
        println!(
            "\nNote: P2PKH/P2WPKH/P2SH/P2WSH are counted as hashed. Some of them are \
             exposed through address reuse; that needs a full-chain scan (not done yet)."
        );
    }

    fn row(&self, label: &str, b: &Bucket) {
        let pct = if self.total.sats == 0 {
            0.0
        } else {
            b.sats as f64 * 100.0 / self.total.sats as f64
        };
        println!(
            "{:<28} {:>14} {:>18.2} {:>7.2}%",
            label,
            b.outputs,
            btc(b.sats),
            pct
        );
    }
}

fn btc(sats: u64) -> f64 {
    sats as f64 / SATS_PER_BTC
}
