# qscan

Measures how much bitcoin a quantum (Shor) attacker could steal: coins whose
public key is visible on chain.

**Results (block 980,239, 15 December 2026): 6.33 M BTC, 31.5% of supply, is
exposed.** The exposed stock grew every year from 2021, then fell by about
0.8 M BTC in the first half of December 2026. See the
[report](docs/REPORT.md).

- **Phase 1 – `qscan utxo`**: classifies every UTXO by script type. P2PK, bare
  multisig and Taproot show the key directly.
- **Phase 2 – `qscan reuse`**: reads every block and its spent outputs while a
  node syncs. Finds P2PKH/P2WPKH/P2SH/P2WSH outputs whose key or script was
  already revealed (address reuse), and replays exposure month by month:
  newly exposed, revealed later (balance left on an address after its first
  spend), spent, and the exposed stock. The replayed final stock is checked
  against the snapshot. Each block's merkle root is checked.

## Phase 1

```bash
bitcoin-cli -rpcclienttimeout=0 dumptxoutset ~/utxo.dat latest
cargo run --release -- utxo ~/utxo.dat --json utxo.json
```

## Phase 2 (second sync)

Works with a pruned node in manual mode (`prune=1`): the node deletes blocks
only when the scanner has saved its progress past them. Node and scanner take
turns: the node runs until it is 20 000 blocks ahead, then its network is
paused while the scanner catches up (a validating node answers REST requests
slowly). Automatic pruning
(`prune=<MB>`) is refused, because one prune can delete hundreds of thousands
of small early blocks at once.

Needs Bitcoin Core 30+ (`/rest/spenttxouts`) and about 7–8 GB of RAM besides
the node: give WSL more memory first (`%UserProfile%\.wslconfig`, then
`wsl --shutdown`):

```ini
[wsl2]
memory=12GB
```

1. In `~/.bitcoin/bitcoin.conf`: `rest=1` and `prune=1`.
2. First night:
   ```bash
   bitcoind -daemon -reindex        # pruned node: downloads the chain again
   ./target/release/qscan reuse ~/utxo.dat --bloom-mb 2048 --json reuse.json
   ```
3. Following nights (no `-reindex`), same scanner command; it resumes from
   `reuse-state.bin`:
   ```bash
   bitcoind -daemon
   ./target/release/qscan reuse ~/utxo.dat --bloom-mb 2048 --json reuse.json
   ```

The scanner waits while the node is stopped, and Ctrl+C saves progress
(progress is also saved every 20 minutes). `--bloom-mb` must stay the same
across runs.

`qscan probe <height> --count N` checks parsing against recent blocks of a
running node.

`qscan audit <from> <to> --warmup-from <height>` lists the transactions that
moved the most coins into and out of exposure in a block range (the blocks
must still be on the node). `scripts/charts.py` draws the report's charts.


## Monthly update

After phase 2, turn the finished scan into a ledger once:

```bash
./target/release/qscan checkpoint ~/utxo.dat      # writes ledger.bin
```

From then on only new blocks are read, so no second full sync is needed:

```bash
scripts/update.sh
```

The script starts the node if needed, waits until it has caught up, runs
`qscan update`, adds a row to `docs/data/updates.csv` and stops the node. It
also lists the largest moves out of exposure since the last update. The
ledger stays 6 blocks below the tip. Every block must follow the previous
one, and exposed, hidden and other coins must add up to the supply after each
block, otherwise the update stops and the ledger file is left as it was.

Checked against a fresh `dumptxoutset` at block 980,245, 729 blocks after the
checkpoint: supply, coins exposed by type, hashed coins and other scripts all
match to the satoshi. A snapshot cannot check the split of hashed coins into
reused and never revealed.

Scripts revealed before the checkpoint are known only through the scan's
Bloom filter, so a few brand-new addresses look reused. Their share is
measured at the checkpoint and taken off as an estimate.

## Notes

- Revealed scripts are kept in a Bloom filter. A false positive makes a fresh
  output count as exposed; the estimated rate is shown while scanning and in
  the final consistency check.
- Hashes are matched by 8-byte prefix; expected false matches over the whole
  chain are below 0.1.
- Spent outputs come from the node's undo data, so every spent script is
  matched exactly. Public keys seen in inputs and in P2PK/multisig outputs are
  recorded too, so a key reused under another address type also counts.
- Taproot script-path keys and keys reused across different script types
  (other than P2PK/multisig → P2PKH/P2WPKH) are not tracked.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option. The report and data in `docs/` are
under the same terms.
