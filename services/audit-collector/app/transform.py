"""Pure record -> row transforms and Prometheus observations (unit-tested without Postgres/Redis)."""
from __future__ import annotations

import json
from datetime import datetime, timezone


def _ts(v) -> datetime:
    """Epoch float/str or ISO-8601 -> aware datetime."""
    if v is None or v == "":
        return datetime.now(timezone.utc)
    try:
        return datetime.fromtimestamp(float(v), tz=timezone.utc)
    except (TypeError, ValueError):
        return datetime.fromisoformat(str(v).replace("Z", "+00:00"))


def _f(v):
    try:
        return None if v in (None, "", "-") else float(v)
    except (TypeError, ValueError):
        return None


def _ip(v):
    return v if v and v != "-" else None


DECISION_COLS = ("ts", "request_id", "sid", "username", "mode", "strategy", "ip", "method", "path", "resource",
                 "sensitivity", "decision", "http_status", "reasons", "risk_score", "r_eff", "risk_source",
                 "risk_trigger", "risk_override", "risk_explanation", "device_claimed", "device", "device_status",
                 "pip_events", "session_action", "enforced", "total_ms", "opa_ms", "risk_ms", "raw")


def decision_row(rec: dict) -> tuple:
    return (_ts(rec.get("epoch") or rec.get("ts")), rec.get("request_id"), rec.get("sid"), rec.get("user"),
            rec.get("mode"), rec.get("strategy"), _ip(rec.get("ip")), rec.get("method"), rec.get("path"),
            rec.get("resource"), rec.get("sensitivity"), rec.get("decision", "UNKNOWN"), rec.get("http_status"),
            list(rec.get("reasons") or []), _f(rec.get("risk_score")), _f(rec.get("r_eff")),
            rec.get("risk_source"), rec.get("risk_trigger"), rec.get("risk_override"),
            rec.get("risk_explanation"), rec.get("device_claimed"), rec.get("device"), rec.get("device_status"),
            list(rec.get("pip_events") or []), rec.get("session_action"), rec.get("enforced"),
            _f(rec.get("total_ms")), _f(rec.get("opa_ms")), _f(rec.get("risk_ms")),
            json.dumps(rec, ensure_ascii=False, default=str))


PEP_COLS = ("ts", "request_id", "ip", "method", "uri", "status", "decision", "reasons", "user_agent", "device_id",
            "request_time", "authz_time")


def pep_row(rec: dict) -> tuple:
    status = rec.get("status")
    return (_ts(rec.get("ts")), rec.get("request_id"), _ip(rec.get("ip")), rec.get("method"), rec.get("uri"),
            int(status) if str(status or "").isdigit() else None, rec.get("decision") or None,
            rec.get("reasons") or None, rec.get("user_agent"), rec.get("device_id") or None,
            _f(rec.get("request_time")), _f(rec.get("authz_time")))


def risk_row(stream_id: str, m: dict) -> tuple:
    return (_ts(m.get("ts")), m["sid"], float(m["score"]), _f(m.get("prev")), m.get("override") or None,
            m.get("trigger"), stream_id)


def enforcement_row(stream_id: str, m: dict) -> tuple:
    detail = json.loads(m.get("detail") or "{}")
    return (_ts(m.get("ts")), m["sid"], m["action"], detail.get("reason"), detail.get("source"),
            json.dumps(detail), stream_id)


def event_row(stream_id: str, m: dict) -> tuple:
    return (_ts(m.get("ts")), m.get("type", "?"), m.get("sid") or None, m.get("detail") or "{}", stream_id)


def trigger_kind(trigger: str | None) -> str:
    """'event:ip_changed' -> 'event', 'periodic:S2' -> 'periodic' (bounded label cardinality)."""
    return (trigger or "unknown").split(":", 1)[0]


def complete_lines(buf: bytes) -> tuple[list[bytes], int]:
    """Split a read buffer into complete lines; return (lines, bytes consumed).
    A trailing partial line (writer mid-append) is left for the next read."""
    end = buf.rfind(b"\n")
    if end < 0:
        return [], 0
    return [ln for ln in buf[:end].split(b"\n") if ln.strip()], end + 1
