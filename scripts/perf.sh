#!/usr/bin/env bash
# RQ3 live cost: latency and CPU/RAM per configuration (mode A, mode B with S1/S2/S4/S5)
# under open-loop load, then a report joined with the audit DB.
#   Usage: scripts/perf.sh                          defaults below
#          CONFIGS="A S1 S5" RATES="10 30" DURATION=60 scripts/perf.sh
# Run it alone on the VM (no other experiment), with the SOC VMs off, so CPU numbers mean something.
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/lib-mode.sh
CONFIGS="${CONFIGS:-A S1 S2 S4 S5}"
RATES="${RATES:-10 30 60}"
DURATION="${DURATION:-60}"
ORIG_MODE=$(grep '^TW_MODE=' .env | cut -d= -f2)
ORIG_REEVAL=$(grep '^TW_REEVAL=' .env | cut -d= -f2 || echo S5)
out="experiments/runs/$(date +%Y%m%d-%H%M%S)-perf"
mkdir -p "$out"
echo "== perf -> $out (configs: $CONFIGS; rates: $RATES req/s; $DURATION s each)"
stack_up

sample_stats() {   # one docker stats line per container every ~2 s, tagged with the window
  while :; do
    docker stats --no-stream --format '{{json .}}' | sed "s/^{/{\"label\":\"$1\",\"rate\":$2,\"ts\":$(date +%s),/" \
      >> "$out/stats.jsonl"
    sleep 1
  done
}

for cfg in $CONFIGS; do
  if [ "$cfg" = A ]; then mode=A
  else
    mode=B
    if grep -q '^TW_REEVAL=' .env; then sed -i "s/^TW_REEVAL=.*/TW_REEVAL=$cfg/" .env
    else echo "TW_REEVAL=$cfg" >> .env; fi
  fi
  switch_mode "$mode"
  for rate in $RATES; do
    reset_identity
    sample_stats "$cfg" "$rate" & spid=$!
    q $DC run --rm -T tester python experiments/twexp/load.py --mode "$mode" --label "$cfg" \
        --rate "$rate" --duration "$DURATION" --out "$out"
    kill "$spid" 2>/dev/null || true; wait "$spid" 2>/dev/null || true
    tail -1 "$TW_LOG"
    sleep 5                                             # idle gap between windows
  done
done

sed -i "s/^TW_REEVAL=.*/TW_REEVAL=$ORIG_REEVAL/" .env
switch_mode "$ORIG_MODE"
sleep 5                                                 # let the audit collector catch up
$DC run --rm -T analyst python experiments/twexp/perf_report.py "$out"
