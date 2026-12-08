mod classify;
mod encoding;
mod report;
mod snapshot;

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
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Utxo { snapshot, json } => scan_utxo(&snapshot, json.as_deref()),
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
        report.add(&coin);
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
