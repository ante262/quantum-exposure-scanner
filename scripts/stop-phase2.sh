#!/usr/bin/env bash
# Stops the phase 2 scanner (saving its progress) and then the node, cleanly.
if pgrep -x qscan >/dev/null; then
  echo "Saving scanner progress ..."
  pkill -INT -x qscan
  while pgrep -x qscan >/dev/null; do sleep 2; done
fi
if bitcoin-cli getblockcount >/dev/null 2>&1; then
  echo "Stopping node ..."
  bitcoin-cli stop
  while pgrep -f "^bitcoind" >/dev/null; do sleep 2; done
  sleep 5
fi
echo "Stopped."
