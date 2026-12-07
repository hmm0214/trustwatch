#!/usr/bin/env bash
# Demo for the advisor/committee: the same attack scenario against mode A, then mode B,
# printed request by request. Takes about 3-4 minutes including start-up.
#   Usage: scripts/demo.sh [scenario]      default A2 (stolen token used from another device/network)
# Open Grafana (make obs, dashboard tw-session) beside it to show the risk score and revocation.
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/lib-mode.sh
SC="${1:-A2}"
ORIG_MODE=$(grep '^TW_MODE=' .env | cut -d= -f2)

t0=$(date +%s)
echo "== Khởi động hệ thống"
$DC up -d --wait >/dev/null
echo "   sẵn sàng sau $(( $(date +%s) - t0 )) s"

show() {   # print one run as a request-by-request table
  $DC run --rm -T tester python - "$1/runs.jsonl" <<'EOF'
import json, sys
run = json.loads(open(sys.argv[1]).readline())
t0, ta = run["t_start"], run.get("t_attack")
got = tot = 0
for r in run["records"]:
    who = "KẺ TẤN CÔNG" if r["actor"] == "attacker" else "người dùng"
    mark = ""
    if r.get("objective"):
        tot += 1
        if r["status"] == 200:
            got += 1; mark = "  <-- lấy được dữ liệu"
        else:
            mark = "  <-- bị chặn"
    print(f"  +{r['t'] - t0:5.0f}s  {who:12} {r['resource']:10} {r['zone']:8} HTTP {r['status']}  {r['decision']:8}{mark}")
if ta:
    print(f"  Tấn công bắt đầu ở giây {ta - t0:.0f}. Kẻ tấn công lấy được {got}/{tot} request mục tiêu.")
EOF
}

for MODE in A B; do
  echo
  if [ "$MODE" = A ]; then echo "== Chế độ A: MFA khi đăng nhập + RBAC, tin tới khi token hết hạn"
  else echo "== Chế độ B: xác thực liên tục dựa trên rủi ro"; fi
  switch_mode "$MODE"
  reset_identity
  out="experiments/runs/demo-$(date +%Y%m%d-%H%M%S)-$MODE"
  $DC run --rm -T tester python experiments/twexp/live.py --mode "$MODE" --seeds 1 \
      --only "$SC" --skip --fast --out "$out" >/dev/null
  show "$out"
done

[ "$ORIG_MODE" != B ] && switch_mode "$ORIG_MODE"
echo
echo "Xong sau $(( $(date +%s) - t0 )) s."
