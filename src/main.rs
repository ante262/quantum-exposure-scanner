mod audit;
mod block;
mod classify;
mod encoding;
mod hash;
mod history;
mod ledger;
mod node;
mod report;
mod reuse;
mod script;
mod snapshot;
mod targets;
mod update;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::fs::File;
use std::io::BufReader;
use std::path::PathBuf;
use std::time::Instant;

#[derive(Parser)]
#[command(version, about = "Quantum exposure scanner for the Bitcoin UTXO set")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Analyse a snapshot written by `bitcoin-cli dumptxoutset`.
    Utxo {
        snapshot: PathBuf,
        /// Also write the report as JSON.
        #[arg(long)]
        json: Option<PathBuf>,
    },
    /// Find hashed UTXOs whose key was revealed, by reading every block from
    /// a syncing node (needs `rest=1`). Resumable; can be stopped any time.
    Reuse {
        snapshot: PathBuf,
        /// Progress file, reused on the next run.
        #[arg(long, default_value = "reuse-state.bin")]
        state: PathBuf,
        #[arg(long, default_value = "127.0.0.1:8332")]
        node: String,
        /// Bitcoin data directory (for the RPC cookie). Default: ~/.bitcoin
        #[arg(long)]
        datadir: Option<PathBuf>,
        /// Memory for the set of revealed scripts. More means fewer false positives.
        #[arg(long, default_value_t = 2048)]
        bloom_mb: usize,
        #[arg(long)]
        json: Option<PathBuf>,
    },
    /// Turn a finished `reuse` scan into a ledger that `update` can extend.
    Checkpoint {
        /// The snapshot the scan was run against.
        snapshot: PathBuf,
        #[arg(long, default_value = "reuse-state.bin")]
        state: PathBuf,
        /// Must match the value used for `reuse`.
        #[arg(long, default_value_t = 2048)]
        bloom_mb: usize,
        #[arg(long, default_value = "ledger.bin")]
        ledger: PathBuf,
    },
    /// Read the blocks since the last update and print current exposure.
    Update {
        #[arg(long, default_value = "ledger.bin")]
        ledger: PathBuf,
        #[arg(long, default_value = "127.0.0.1:8332")]
        node: String,
        /// Stop at this height instead of 6 blocks below the tip.
        #[arg(long)]
        to: Option<u32>,
        /// Write totals and all monthly flows as JSON.
        #[arg(long)]
        json: Option<PathBuf>,
        /// Append one row with the totals to this CSV file.
        #[arg(long)]
        csv: Option<PathBuf>,
    },
    /// Show which transactions moved coins into and out of exposure over a
    /// block range (to check a month of the flow table).
    Audit {
        /// First block to report.
        from: u32,
        /// Last block to report.
        to: u32,
        /// Start collecting revealed keys here (blocks must still be on the node).
        #[arg(long)]
        warmup_from: Option<u32>,
        /// How many of the largest moves to list.
        #[arg(long, default_value_t = 25)]
        top: usize,
        #[arg(long, default_value = "127.0.0.1:8332")]
        node: String,
    },
    /// Check block and spent-output parsing on recent blocks of a running node.
    Probe {
        /// First block height.
        from: u32,
        #[arg(long, default_value_t = 100)]
        count: u32,
        #[arg(long, default_value = "127.0.0.1:8332")]
        node: String,
    },
}

fn default_datadir() -> Result<PathBuf> {
    Ok(PathBuf::from(std::env::var("HOME").context("HOME not set")?).join(".bitcoin"))
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Utxo { snapshot, json } => scan_utxo(&snapshot, json.as_deref()),
        Cmd::Reuse {
            snapshot,
            state,
            node,
            datadir,
            bloom_mb,
            json,
        } => {
            let datadir = match datadir {
                Some(d) => d,
                None => default_datadir()?,
            };
            let node = node::Node::new(node, datadir);
            reuse::run(&snapshot, &state, &node, bloom_mb, json.as_deref())
        }
        Cmd::Checkpoint {
            snapshot,
            state,
            bloom_mb,
            ledger,
        } => update::checkpoint(&snapshot, &state, bloom_mb, &ledger),
        Cmd::Update {
            ledger,
            node,
            to,
            json,
            csv,
        } => update::run(
            &ledger,
            &node::Node::new(node, default_datadir()?),
            to,
            json.as_deref(),
            csv.as_deref(),
        ),
        Cmd::Audit {
            from,
            to,
            warmup_from,
            top,
            node,
        } => audit::run(
            &node::Node::new(node, default_datadir()?),
            warmup_from.unwrap_or(from),
            from,
            to,
            top,
        ),
        Cmd::Probe { from, count, node } => {
            reuse::probe(&node::Node::new(node, default_datadir()?), from, count)
        }
    }
}

fn scan_utxo(path: &std::path::Path, json: Option<&std::path::Path>) -> Result<()> {
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut reader = snapshot::SnapshotReader::new(BufReader::with_capacity(1 << 22, file))?;
    let total = reader.header.coin_count;
    let fmt = reader
        .header
        .version
        .map_or("legacy".into(), |v| format!("v{v}"));
    eprintln!(
        "Reading {total} UTXOs from {} (format {fmt})",
        path.display()
    );

    let mut report = report::Report::new(&reader.header);
    let start = Instant::now();
    while let Some(coin) = reader.next_coin()? {
        report.add(&coin, false);
        let n = reader.coins_read();
        if n.is_multiple_of(10_000_000) {
            eprintln!(
                "  {n}/{total} ({:.0}%) {:.0?}",
                n as f64 * 100.0 / total as f64,
                start.elapsed()
            );
        }
    }
    eprintln!("Done in {:.1?}\n", start.elapsed());

    report.print();
    if let Some(out) = json {
        std::fs::write(out, serde_json::to_string_pretty(&report)?)
            .with_context(|| format!("writing {}", out.display()))?;
        eprintln!("\nJSON written to {}", out.display());
    }
    Ok(())
}
