"""Policy Information Points backed by Redis.

Writers: ADS (per request), device-service (heartbeats), Keycloak event poller.
Reader: build_signals() turns the stored state of one session into the flat
signal snapshot consumed by the risk model. Only metadata needed for decisions
is stored: no request bodies, no user input.
"""
from __future__ import annotations

import ipaddress
import json
import uuid
from dataclasses import dataclass, field

from . import keys

ACR_TO_LOA = {"gold": 2, "silver": 1, "2": 2, "1": 1, "0": 0}


@dataclass
class TelemetryConfig:
    zones: dict[str, str] = field(default_factory=lambda: {
        "10.10.0.0/16": "TRUSTED", "172.16.0.0/16": "REMOTE", "192.168.50.0/24": "UNTRUSTED"})
    concurrency_window_s: float = 30.0
    velocity_window_s: float = 10.0
    deny_window_s: float = 60.0
    login_fail_window_s: float = 600.0
    heartbeat_stale_s: float = 15.0
    heartbeat_missing_s: float = 30.0      # ADR-7 (09/12): 6 missed beats at the agent's 5 s interval
    retention_s: float = 3600.0
    velocity_event_threshold: int = 25      # requests per velocity window -> "high_velocity" event
    deny_burst_event_threshold: int = 5     # denials per deny window -> "deny_burst" event
    work_hours: tuple[int, int] | None = None     # e.g. (7, 19) local hour; None = disabled


ZONE_RANK = {"TRUSTED": 0, "REMOTE": 1, "UNTRUSTED": 2, "UNKNOWN": 3}


def zone_of(ip: str | None, cfg: TelemetryConfig) -> str:
    if not ip:
        return "UNKNOWN"
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "UNKNOWN"
    for cidr, zone in cfg.zones.items():
        if addr in ipaddress.ip_network(cidr):
            return zone
    return "UNKNOWN"


def emit(r, etype: str, sid: str | None, now: float, **detail) -> None:
    r.xadd(keys.EVENTS, {"type": etype, "sid": sid or "", "ts": f"{now:.3f}",
                         "detail": json.dumps(detail, separators=(",", ":"))}, maxlen=100_000)


# ---------------------------------------------------------------- writers
def record_request(r, *, sid: str, user: str, sub: str, acr: str | None, auth_time: float | None,
                   device_id: str | None, ip: str | None, ua: str | None, now: float,
                   cfg: TelemetryConfig) -> list[str]:
    """Update session telemetry for one request. Returns the events it raised
    (also pushed to the event stream for event-driven re-evaluation)."""
    zone = zone_of(ip, cfg)
    dev = device_id or "-"
    k = keys.sess(sid)
    s = r.hgetall(k)
    events: list[str] = []
    if not s:
        r.hset(k, mapping={
            "user": user, "sub": sub, "created": now, "auth_time": auth_time or now,
            "acr": acr or "", "bound_device": dev, "last_device": dev, "first_ip": ip or "", "last_ip": ip or "",
            "first_zone": zone, "last_zone": zone, "first_ua": ua or "", "last_ua": ua or "",
            "last_seen": now, "status": "active"})
        events.append("session_started")
        if device_id:
            r.sadd(keys.device_sessions(device_id), sid)
    else:
        if (ip or "") != s.get("last_ip"):
            events.append("ip_changed")
            if ZONE_RANK[zone] > ZONE_RANK.get(s.get("last_zone", "UNKNOWN"), 3):
                events.append("zone_downgraded")
        if (ua or "") != s.get("last_ua"):
            events.append("ua_changed")
        if dev != s.get("bound_device"):
            events.append("device_mismatch")
        if (acr or "") != s.get("acr"):
            r.hset(k, "acr", acr or "")                 # step-up raised the LoA
            events.append("acr_changed")
        r.hset(k, mapping={"last_ip": ip or "", "last_zone": zone, "last_ua": ua or "",
                           "last_device": dev, "last_seen": now})
        if auth_time and float(s.get("auth_time", 0)) < auth_time:
            r.hset(k, "auth_time", auth_time)

    ctx_key = keys.sess_ctx(sid)
    ctx = f"{dev}|{ip or '-'}"
    prev = r.hget(ctx_key, ctx)
    first = prev.split(",")[0] if prev else f"{now}"
    overlap_before = _overlapping_contexts(r, sid, now, cfg)[0]
    r.hset(ctx_key, ctx, f"{first},{now}")
    if overlap_before < 2 <= _overlapping_contexts(r, sid, now, cfg)[0]:
        events.append("concurrent_use")             # fires when interleaving starts

    rid = uuid.uuid4().hex
    r.zadd(keys.sess_req(sid), {rid: now})
    r.zremrangebyscore(keys.sess_req(sid), 0, now - cfg.retention_s)
    # behavioural thresholds become events once per window, so event-driven
    # strategies re-score without waiting for a periodic sweep
    if r.zcount(keys.sess_req(sid), now - cfg.velocity_window_s, "+inf") > cfg.velocity_event_threshold:
        if r.set(f"{keys.sess(sid)}:flag:velocity", 1, nx=True, ex=int(cfg.velocity_window_s)):
            events.append("high_velocity")
    if r.zcount(keys.sess_deny(sid), now - cfg.deny_window_s, "+inf") >= cfg.deny_burst_event_threshold:
        if r.set(f"{keys.sess(sid)}:flag:deny", 1, nx=True, ex=int(cfg.deny_window_s)):
            events.append("deny_burst")
    r.zadd(keys.ACTIVE_SESSIONS, {sid: now})
    for e in events:
        emit(r, e, sid, now, ip=ip, device=dev, zone=zone)
    return events


def record_denied(r, sid: str, now: float) -> None:
    r.zadd(keys.sess_deny(sid), {uuid.uuid4().hex: now})


def record_login_failure(r, username: str, now: float) -> None:
    r.zadd(keys.login_fail(username), {uuid.uuid4().hex: now})
    emit(r, "login_failure", None, now, user=username)


def record_heartbeat(r, device_id: str, *, managed: bool, compliant: bool, posture: dict,
                     now: float) -> list[str]:
    k = keys.device(device_id)
    old = r.hgetall(k)
    events = []
    if old and ((old.get("managed") == "1") != managed or (old.get("compliant") == "1") != compliant):
        events.append("posture_changed")
    if not old:
        r.hset(k, "registered_at", now)
    r.hset(k, mapping={"managed": int(managed), "compliant": int(compliant),
                       "posture": json.dumps(posture, separators=(",", ":")), "last_heartbeat": now})
    for e in events:
        emit(r, e, None, now, device=device_id, managed=managed, compliant=compliant)
    return events


# ---------------------------------------------------------------- reader
def _overlapping_contexts(r, sid: str, now: float, cfg: TelemetryConfig) -> tuple[int, int]:
    """Count contexts whose activity intervals overlap within the window.

    A legitimate move (old context stops, new one starts later) does not overlap,
    so it is not counted as concurrent use; replay (both used alternately) is.
    Returns (n_contexts_in_overlap, n_distinct_ips_in_overlap)."""
    active = []
    for ctx, span in r.hgetall(keys.sess_ctx(sid)).items():
        first, last = (float(x) for x in span.split(","))
        if last >= now - cfg.concurrency_window_s:
            active.append((first, last, ctx))
    involved: set[str] = set()
    for i, (f1, l1, c1) in enumerate(active):
        for f2, l2, c2 in active[i + 1:]:
            if l1 > f2 and l2 > f1:
                involved |= {c1, c2}
    ips = {c.split("|", 1)[1] for c in involved}
    return (len(involved) if involved else min(1, len(active))), (len(ips) if involved else 1)


def heartbeat_state(dev: dict, now: float, cfg: TelemetryConfig) -> str:
    if not dev or not dev.get("last_heartbeat"):
        return "MISSING"
    age = now - float(dev["last_heartbeat"])
    if age <= cfg.heartbeat_stale_s:
        return "FRESH"
    if age <= cfg.heartbeat_missing_s:
        return "STALE"
    return "MISSING"


def build_signals(r, sid: str, now: float, cfg: TelemetryConfig, *,
                  request_device: str | None = None) -> dict:
    """Flat signal snapshot (field names = risk_engine.model.Signals)."""
    s = r.hgetall(keys.sess(sid))
    bound = s.get("bound_device", "-")
    req_dev = request_device if request_device is not None else s.get("last_device", bound)
    dev_id = None if bound == "-" else bound
    dev = r.hgetall(keys.device(dev_id)) if dev_id else {}
    n_ctx, n_ips = _overlapping_contexts(r, sid, now, cfg)
    acr = s.get("acr", "")

    def count(key: str, window: float) -> int:
        return int(r.zcount(key, now - window, "+inf"))

    off_hours = False
    if cfg.work_hours:
        import time as _t
        hour = _t.localtime(now).tm_hour
        off_hours = not (cfg.work_hours[0] <= hour < cfg.work_hours[1])

    first_zone, last_zone = s.get("first_zone", "UNKNOWN"), s.get("last_zone", "UNKNOWN")
    return {
        "loa": ACR_TO_LOA.get(acr, 1),
        "failed_logins_10m": count(keys.login_fail(s.get("user", "")), cfg.login_fail_window_s),
        "device_registered": bool(dev),
        "device_managed": dev.get("managed") == "1",
        "device_compliant": dev.get("compliant") == "1",
        "heartbeat": heartbeat_state(dev, now, cfg) if dev_id else "NONE",
        "heartbeat_age_s": (max(0.0, now - float(dev["last_heartbeat"]))
                            if dev.get("last_heartbeat") else 1e9),
        "device_mismatch": (req_dev or "-") != bound,
        "concurrent_contexts": n_ctx,
        "ua_changed": s.get("first_ua", "") != s.get("last_ua", ""),
        "req_rate_10s": count(keys.sess_req(sid), cfg.velocity_window_s) * (10.0 / cfg.velocity_window_s),
        "deny_burst_60s": count(keys.sess_deny(sid), cfg.deny_window_s),
        "zone": last_zone,
        "ip_changed": s.get("first_ip", "") != s.get("last_ip", ""),
        "zone_downgraded": ZONE_RANK.get(last_zone, 3) > ZONE_RANK.get(first_zone, 3),
        "concurrent_ips": n_ips,
        "auth_age_s": max(0.0, now - float(s.get("auth_time", now))),
        "session_age_s": max(0.0, now - float(s.get("created", now))),
        "off_hours": off_hours,
        "sid_revoked": bool(r.exists(keys.revoked(sid))),
    }
