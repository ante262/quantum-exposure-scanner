# qscan

Measures how much bitcoin a quantum (Shor) attacker could steal: coins whose
public key is visible on chain.

- **Phase 1 – `qscan utxo`**: classifies every UTXO by script type. P2PK, bare
  multisig and Taproot show the key directly.
- **Phase 2 – `qscan reuse`**: reads every block while a node syncs and finds
  P2PKH/P2WPKH/P2SH/P2WSH outputs whose key or script was already revealed by
  an earlier spend (address reuse). Each block's merkle root is checked.

## Phase 1

```bash
bitcoin-cli -rpcclienttimeout=0 dumptxoutset ~/utxo.dat latest
cargo run --release -- utxo ~/utxo.dat --json utxo.json
```

## Phase 2 (second sync)

Works with a pruned node: blocks are read before pruning deletes them, and
the node's network is paused if the scanner falls behind.

1. Add `rest=1` to `~/.bitcoin/bitcoin.conf`.
2. First night:
   ```bash
   bitcoind -daemon -reindex        # pruned node: downloads the chain again
   ./target/release/qscan reuse ~/utxo.dat --json reuse.json
   ```
3. Following nights (no `-reindex`), same scanner command; it resumes from
   `reuse-state.bin`:
   ```bash
   bitcoind -daemon
   ./target/release/qscan reuse ~/utxo.dat --json reuse.json
   ```

The scanner waits while the node is stopped, and Ctrl+C saves progress.

## Notes

- Hashes are matched by 8-byte prefix; expected false matches over the whole
  chain are below 0.1.
- Spent outputs' types are unknown when reading a block, so every plausible
  key/script in an input is recorded. Extra hashes can't match unrelated
  outputs.
- Taproot script-path keys and keys reused across different script types
  (other than P2PK/multisig → P2PKH/P2WPKH) are not tracked.
