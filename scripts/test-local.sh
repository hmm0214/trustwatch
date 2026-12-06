#!/usr/bin/env bash
# Run every test that does not need Docker (Windows Git Bash or Linux).
# Needs: uv; OPA binary in PATH or TW_OPA_BIN.
set -euo pipefail
cd "$(dirname "$0")/.."
OPA="${TW_OPA_BIN:-$(command -v opa || true)}"
[ -n "$OPA" ] || { echo "set TW_OPA_BIN to an OPA 1.x binary"; exit 1; }
U="uvx --python 3.11 --with fakeredis --with httpx --with fastapi --with redis --with-editable libs/twcommon pytest -q -p no:cacheprovider"
# each service has its own "app" package: run suites in separate processes
for t in services/risk-engine/tests services/session-controller/tests services/ads/tests libs/twcommon/tests; do
  echo "== $t"; $U "$t"
done
echo "== opa"; "$OPA" check --strict deploy/opa/bundle; "$OPA" test deploy/opa/bundle
echo "== logic scenarios"; (cd tests/logic && TW_OPA_BIN="$OPA" uvx --python 3.11 --with fakeredis --with httpx --with redis pytest -q -p no:cacheprovider .)
