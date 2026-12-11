#!/usr/bin/env bash
# Starts the node and the phase 2 scanner if they are not already running.
cd "$(dirname "$0")/.." || exit 1
if ! pgrep -f "^bitcoind" >/dev/null; then
  MALLOC_ARENA_MAX=1 bitcoind -daemon -dbcache=3000
fi
if ! pgrep -x qscan >/dev/null; then
  setsid nohup ./target/release/qscan reuse ~/utxo.dat --bloom-mb 2048 --json reuse.json \
    >> reuse.log 2>&1 < /dev/null &
fi
sleep 3
echo "Node and scanner running. Progress: tail -f $PWD/reuse.log"
free -h | head -2
