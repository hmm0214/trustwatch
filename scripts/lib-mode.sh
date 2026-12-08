# Shared helpers for scripts that switch the stack between mode A and mode B.
# Source it from the repo root:  . scripts/lib-mode.sh
DC="${DC:-docker compose}"
TW_LOG="${TW_LOG:-/tmp/tw-compose.log}"

# q CMD...: run quietly (stdout+stderr to $TW_LOG); on failure show the tail and fail.
q() {
  "$@" >>"$TW_LOG" 2>&1 || { echo "LỖI: $* (chi tiết: $TW_LOG)" >&2; tail -15 "$TW_LOG" >&2; return 1; }
}

# Long-running services. kc-init is a one-shot job: `up --wait` on the whole project fails
# once it has exited (even with code 0), so it is run separately, synchronously.
CORE_SERVICES="postgres keycloak opa redis demo-app ads risk-engine session-controller device-service pep audit-collector"

# stack_up [extra compose-up flags]: start the core services, wait until healthy, then make
# sure the Keycloak LoA flow exists (kc-init is idempotent).
stack_up() {
  q $DC up -d --wait "$@" $CORE_SERVICES
  q $DC run --rm -T kc-init
}

# switch_mode A|B: set TW_MODE, recreate the services that read it and give them fresh state.
switch_mode() {
  sed -i "s/^TW_MODE=.*/TW_MODE=$1/" .env
  q $DC up -d --wait ads risk-engine session-controller
  sleep 3                                               # let the poller do its start-up ingestion
  q $DC exec -T redis redis-cli FLUSHDB                 # fresh PIP state per mode
  q $DC restart device-service && sleep 3              # re-seed device enrollment into Redis
  # Recreating ads/device-service can change their IPs; nginx resolves upstream blocks only
  # at start, so without this restart the PEP calls a stale IP and every request gets 500.
  q $DC restart pep && sleep 2
}

# Login failures are counted per user over 10 minutes; clear them so one run does not
# raise the identity risk of the next.
reset_identity() {
  q $DC exec -T redis sh -c 'redis-cli --scan --pattern "tw:user:*:loginfail" | xargs -r redis-cli del'
}
