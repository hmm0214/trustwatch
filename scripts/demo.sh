#!/usr/bin/env bash
# Demo: the same scenarios against mode A, then mode B,
# printed request by request.
#   Usage: scripts/demo.sh [scenario ...]     default: A2 (stolen token used from another device/network)
#          scripts/demo.sh A2 B10 B1          suggested order: attack, then two legitimate sessions
#   MODES="B" scripts/demo.sh B10 B1          only mode B
#   MODES="A B+ B" scripts/demo.sh A2 B10     B+ = mode-B policy with MFA at login (fair control for A)
#   PAUSE=1 scripts/demo.sh A2 B10 B1         wait for Enter before each scene (presenter mode)
# Open Grafana (make obs, dashboard tw-session) beside it to show the risk score and revocation;
# afterwards `make audit-demo` joins ADS decisions with PEP responses (scene 4).
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/lib-mode.sh
SCENARIOS=("${@:-A2}")
MODES="${MODES:-A B}"
PAUSE="${PAUSE:-0}"
ORIG_MODE=$(grep '^TW_MODE=' .env | cut -d= -f2)

t0=$(date +%s)
echo "== Khởi động hệ thống"
stack_up
echo "   sẵn sàng sau $(( $(date +%s) - t0 )) s"

show() {   # print one run as a request-by-request table
  $DC run --rm -T tester python - "$1/runs.jsonl" 2>>"$TW_LOG" <<'EOF'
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
else:
    user = [r for r in run["records"] if r["actor"] == "user"]
    mfa = sum(1 for x in run.get("logins", []) if x.get("acr") == "gold")         + sum(1 for r in user if r["decision"] == "STEP_UP" and not r.get("retry"))
    bad = sum(1 for r in user if r["status"] != 200 and not any(
        q.get("retry") and q["resource"] == r["resource"] and q["t"] > r["t"] for q in user))
    n = sum(1 for r in user if not r.get("retry"))
    print(f"  Phiên hợp lệ: {n} request, hỏi MFA {mfa} lần, {bad} request bị từ chối sau cùng.")
EOF
}

for MODE in $MODES; do
  echo
  case "$MODE" in
    A)  echo "== Chế độ A: MFA khi đăng nhập + RBAC, tin tới khi token hết hạn" ;;
    B+) echo "== Chế độ B+: chính sách B, nhưng đăng nhập luôn MFA như A" ;;
    *)  echo "== Chế độ B: xác thực liên tục dựa trên rủi ro" ;;
  esac
  switch_mode "${MODE%+}"                              # B+ runs on a mode-B stack
  for SC in "${SCENARIOS[@]}"; do
    [ "$PAUSE" = 1 ] && read -r -p "   [Enter] chạy $SC ở chế độ $MODE " _ </dev/tty
    echo "-- $SC (chế độ $MODE)"
    reset_identity
    out="experiments/runs/demo-$(date +%Y%m%d-%H%M%S)-$MODE-$SC"
    q $DC run --rm -T tester python experiments/twexp/live.py --mode "$MODE" --seeds 1 \
        --only "$SC" --skip --fast --out "$out"
    show "$out"
  done
done

if [ "$(grep "^TW_MODE=" .env | cut -d= -f2)" != "$ORIG_MODE" ]; then switch_mode "$ORIG_MODE"; fi
echo
echo "Xong sau $(( $(date +%s) - t0 )) s. Tiếp theo (Màn 4): make audit-demo"
