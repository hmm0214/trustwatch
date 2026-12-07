#!/usr/bin/env bash
# Live E2 on the VM: run every scenario through the real stack in mode A, then mode B,
# then join with the audit DB and write a report.  Usage: scripts/live-e2.sh [seeds] [extra live.py args]
set -euo pipefail
cd "$(dirname "$0")/.."
SEEDS="${1:-2}"; shift || true
DC="docker compose"
dirs=()
for MODE in A B; do
  sed -i "s/^TW_MODE=.*/TW_MODE=${MODE}/" .env
  $DC up -d --wait ads risk-engine session-controller >/dev/null
  $DC exec -T redis redis-cli FLUSHDB >/dev/null        # fresh PIP state per mode
  $DC restart device-service >/dev/null && sleep 3     # re-seed device enrollment into Redis
  out="experiments/runs/$(date +%Y%m%d-%H%M%S)-live-${MODE}"
  $DC run --rm -T tester python experiments/twexp/live.py --mode "$MODE" --seeds "$SEEDS" --fast --out "$out" "$@"
  dirs+=("$out")
done
sleep 5                                                 # let the audit collector catch up
$DC run --rm -T analyst python experiments/twexp/live_join.py "${dirs[@]}"
