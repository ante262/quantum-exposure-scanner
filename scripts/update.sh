#!/usr/bin/env bash
# Brings ledger.bin up to date with the chain: starts the node if needed,
# lets it catch up, reads the new blocks and adds a row to the CSV.
set -euo pipefail
cd "$(dirname "$0")/.."
started=
if ! pgrep -f "^bitcoind" >/dev/null; then
  MALLOC_ARENA_MAX=1 bitcoind -daemon -dbcache=1000
  started=1
fi
stop_node() {
  [ -n "$started" ] || return 0
  bitcoin-cli stop || return 0
  while pgrep -f "^bitcoind" >/dev/null; do sleep 2; done
}
trap stop_node EXIT
./target/release/qscan update --json ledger.json --csv docs/data/updates.csv
