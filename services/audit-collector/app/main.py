"""TrustWatch audit collector: off the request path, never slows the PEP.

Sources
  /var/log/trustwatch/ads-decisions.jsonl  (ADS, one line per decision)
  /var/log/trustwatch/pep-access.jsonl     (Nginx PEP access log)
  Redis streams tw:risk-updates, tw:enforcement, tw:events
Sinks
  Postgres database "trustwatch" (schema.sql), rows + read positions in ONE transaction
  -> after a crash or restart nothing is lost and nothing is inserted twice
  Prometheus metrics on :9100/metrics
"""
from __future__ import annotations

import json
import logging
import os
import time
from pathlib import Path

import psycopg
import redis
from prometheus_client import Counter, Gauge, Histogram, start_http_server

from . import transform as T

LOG_DIR = Path(os.getenv("TW_LOG_DIR", "/var/log/trustwatch"))
PG_DSN = os.getenv("TW_PG_DSN", "postgresql://keycloak:tw-lab-pg@postgres:5432/keycloak")
PG_DB = os.getenv("TW_PG_AUDIT_DB", "trustwatch")
REDIS_URL = os.getenv("TW_REDIS_URL", "redis://redis:6379/0")
POLL_S = float(os.getenv("TW_COLLECT_POLL_S", "0.5"))
BATCH = int(os.getenv("TW_COLLECT_BATCH", "2000"))

log = logging.getLogger("audit-collector")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

LAT_BUCKETS = (0.5, 1, 2, 3, 5, 7.5, 10, 15, 20, 30, 50, 75, 100, 200, 500, 1000)
M_DEC = Counter("tw_decisions_total", "PEP decisions by the ADS", ["mode", "decision", "resource", "status"])
M_LAT = Histogram("tw_decision_latency_ms", "ADS latency by stage (ms)", ["stage"], buckets=LAT_BUCKETS)
M_PEP = Counter("tw_pep_requests_total", "Requests seen by the PEP", ["status"])
M_PEP_T = Histogram("tw_pep_request_seconds", "End-to-end PEP request time (s)",
                    buckets=(0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5))
M_RISK = Counter("tw_risk_evaluations_total", "Risk evaluations", ["trigger"])
M_SCORE = Histogram("tw_risk_score", "Session risk scores R_t", buckets=(10, 20, 30, 40, 50, 60, 70, 85, 100))
M_ENF = Counter("tw_enforcement_total", "PA enforcement actions", ["action", "source"])
M_EVT = Counter("tw_pip_events_total", "PIP events", ["type"])
M_ACTIVE = Gauge("tw_active_sessions", "Sessions seen in the last 10 minutes")
M_REVOKED = Gauge("tw_revoked_sessions", "Sessions currently on the deny-list")
M_LAG = Gauge("tw_collector_lag_seconds", "Age of the newest row written", ["source"])
M_ROWS = Counter("tw_collector_rows_total", "Rows written to Postgres", ["table"])


def ensure_db() -> str:
    """Create the audit database (first start) and apply the idempotent schema."""
    with psycopg.connect(PG_DSN, autocommit=True) as c:
        if not c.execute("SELECT 1 FROM pg_database WHERE datname = %s", (PG_DB,)).fetchone():
            c.execute(f'CREATE DATABASE "{PG_DB}"')
            log.info("created database %s", PG_DB)
    dsn = PG_DSN.rsplit("/", 1)[0] + "/" + PG_DB
    with psycopg.connect(dsn, autocommit=True) as c:
        c.execute((Path(__file__).parent / "schema.sql").read_text())
    return dsn


def _get_pos(cur, source: str, default: str) -> str:
    row = cur.execute("SELECT position FROM collector_state WHERE source = %s", (source,)).fetchone()
    return row[0] if row else default


def _set_pos(cur, source: str, pos: str) -> None:
    cur.execute("INSERT INTO collector_state (source, position) VALUES (%s, %s) "
                "ON CONFLICT (source) DO UPDATE SET position = EXCLUDED.position", (source, pos))


def _insert(cur, table: str, cols: tuple, rows: list[tuple], conflict: str = "") -> None:
    if not rows:
        return
    ph = ", ".join(["%s"] * len(cols))
    cur.executemany(f"INSERT INTO {table} ({', '.join(cols)}) VALUES ({ph}) {conflict}", rows)
    M_ROWS.labels(table).inc(len(rows))


def collect_file(conn, name: str, table: str, cols: tuple, to_row, observe) -> int:
    path = LOG_DIR / name
    if not path.exists():
        return 0
    with conn.transaction(), conn.cursor() as cur:
        pos = int(_get_pos(cur, f"file:{name}", "0"))
        size = path.stat().st_size
        if size < pos:                      # rotated or truncated
            log.warning("%s shrank (%d < %d): reading from start", name, size, pos)
            pos = 0
        with path.open("rb") as f:
            f.seek(pos)
            buf = f.read(4 * 1024 * 1024)
        lines, used = T.complete_lines(buf)
        rows = []
        for ln in lines[:BATCH * 5]:
            try:
                rec = json.loads(ln)
            except json.JSONDecodeError:
                continue
            rows.append(to_row(rec))
            observe(rec)
        _insert(cur, table, cols, rows)
        _set_pos(cur, f"file:{name}", str(pos + used))
        if rows:
            M_LAG.labels(table).set(max(0.0, time.time() - rows[-1][0].timestamp()))
        return len(rows)


def collect_stream(conn, r, stream: str, table: str, cols: tuple, to_row, observe) -> int:
    with conn.transaction(), conn.cursor() as cur:
        last = _get_pos(cur, f"stream:{stream}", "0-0")
        entries = r.xrange(stream, min=f"({last}", count=BATCH) if last != "0-0" else r.xrange(stream, count=BATCH)
        if not entries:
            return 0
        rows = []
        for sid_, m in entries:
            rows.append(to_row(sid_, m))
            observe(m)
        _insert(cur, table, cols, rows, "ON CONFLICT (stream_id) DO NOTHING")
        _set_pos(cur, f"stream:{stream}", entries[-1][0])
        M_LAG.labels(table).set(max(0.0, time.time() - rows[-1][0].timestamp()))
        return len(rows)


def _obs_decision(rec):
    M_DEC.labels(rec.get("mode") or "?", rec.get("decision") or "?", rec.get("resource") or "none",
                  str(rec.get("http_status"))).inc()
    for stage, key in (("total", "total_ms"), ("opa", "opa_ms"), ("risk", "risk_ms"), ("sc", "sc_ms")):
        if isinstance(rec.get(key), (int, float)):
            M_LAT.labels(stage).observe(rec[key])


def _obs_pep(rec):
    M_PEP.labels(str(rec.get("status"))).inc()
    t = T._f(rec.get("request_time"))
    if t is not None:
        M_PEP_T.observe(t)


def _obs_risk(m):
    M_RISK.labels(T.trigger_kind(m.get("trigger"))).inc()
    M_SCORE.observe(float(m["score"]))


def _obs_enf(m):
    src = json.loads(m.get("detail") or "{}").get("source", "?")
    M_ENF.labels(m.get("action", "?"), T.trigger_kind(src)).inc()


def _obs_evt(m):
    M_EVT.labels(m.get("type", "?")).inc()


def main() -> None:
    start_http_server(int(os.getenv("TW_METRICS_PORT", "9100")))
    while True:
        try:
            dsn = ensure_db()
            break
        except psycopg.OperationalError as e:
            log.warning("postgres not ready: %s", e)
            time.sleep(2)
    r = redis.Redis.from_url(REDIS_URL, decode_responses=True)
    log.info("collecting from %s and redis into %s", LOG_DIR, PG_DB)
    while True:                              # reconnect loop
        try:
            with psycopg.connect(dsn) as conn:
                _loop(conn, r)
        except psycopg.OperationalError as e:
            log.warning("postgres connection lost: %s", e)
            time.sleep(2)


def _loop(conn, r) -> None:
        while True:
            if conn.closed:
                return
            n = 0
            try:
                n += collect_file(conn, "ads-decisions.jsonl", "decisions", T.DECISION_COLS, T.decision_row,
                                  _obs_decision)
                n += collect_file(conn, "pep-access.jsonl", "pep_access", T.PEP_COLS, T.pep_row, _obs_pep)
                n += collect_stream(conn, r, "tw:risk-updates", "risk_updates",
                                    ("ts", "sid", "score", "prev", "override", "trigger", "stream_id"),
                                    T.risk_row, _obs_risk)
                n += collect_stream(conn, r, "tw:enforcement", "enforcement",
                                    ("ts", "sid", "action", "reason", "source", "detail", "stream_id"),
                                    T.enforcement_row, _obs_enf)
                n += collect_stream(conn, r, "tw:events", "pip_events",
                                    ("ts", "type", "sid", "detail", "stream_id"), T.event_row, _obs_evt)
                now = time.time()
                M_ACTIVE.set(r.zcount("tw:sessions:active", now - 600, "+inf"))
                M_REVOKED.set(sum(1 for _ in r.scan_iter("tw:revoked:*", count=500)))
            except psycopg.OperationalError:
                raise
            except (redis.RedisError, psycopg.Error) as e:
                log.warning("collect failed (will retry): %s", e)
                time.sleep(2)
            if n == 0:
                time.sleep(POLL_S)


if __name__ == "__main__":
    main()
