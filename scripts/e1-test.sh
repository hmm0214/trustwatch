#!/usr/bin/env bash
# E1 end-to-end tests through the PEP. They check the baseline (mode A), so a stack left
# in mode B is switched to A for the run and switched back afterwards.
#   Usage: scripts/e1-test.sh [extra pytest args]      (make test runs it after the OPA tests)
set -uo pipefail
cd "$(dirname "$0")/.."
. scripts/lib-mode.sh
mode=$(grep '^TW_MODE=' .env | cut -d= -f2)
if [ "$mode" != A ]; then
  echo "stack is in mode $mode: switching to mode A for the E1 tests"
  switch_mode A
fi
$DC run --rm tester pytest -v tests --ignore=tests/logic "$@"
rc=$?
if [ "$mode" != A ]; then
  echo "switching back to mode $mode"
  switch_mode "$mode"
fi
exit $rc
