#!/usr/bin/env bash
# Rebuild every number from the committed answers, receipts and truth snapshots. Spends nothing.
set -euo pipefail
cd "$(dirname "$0")"
echo "== tests";            python3 tests/test_touchstone.py
echo "== labels";           python3 bench/reality.py label > /dev/null
echo "== report";           python3 bench/reality.py report | grep '^=='
echo "== board + site";     python3 bench/board.py && python3 site/build.py
echo "== material";         python3 bench/testbench.py pairs --anjoman
ADAPTER=adapter-GENERIC-2d70a84881dd.safetensors
if [[ -n "${TG_FOUNDATION:-}" && -f "$ADAPTER" ]]; then
  echo "== grader (offline, a few minutes)"
  python3 judge/keccak.py "$ADAPTER"
  python3 bench/reality.py score
  python3 bench/history.py compare | tail -1
  python3 bench/testbench.py run --adapter "$ADAPTER" --out /tmp/testbench_GENERIC.json | tail -12
else
  echo "== grader steps skipped: set TG_FOUNDATION and put $ADAPTER in the repo root (see README)"
fi
