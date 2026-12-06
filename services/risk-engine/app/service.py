"""Risk-engine service logic (Redis-backed, clock-injectable, testable with fakeredis).

evaluate_session(): PIP snapshot -> risk model -> store tw:risk:<sid> -> publish
to tw:risk-updates so the Policy Administrator (session-controller) can act
without waiting for the next request.

Re-evaluation strategies (RQ3), selected with TW_REEVAL:
  S1 per_request : ADS calls /evaluate on every request (no workers here)
  S2 periodic_5  : sweep all active sessions every 5 s
  S3 periodic_30 : sweep all active sessions every 30 s
  S4 event       : recompute only on PIP events (tw:events), ADS reads cache
  S5 hybrid      : S4 + ADS evaluates per request for sensitivity >= 2
                   + heartbeat sweep every 5 s (catches silent agent death)
"""
from __future__ import annotations

import json
from dataclasses import asdict, fields

from twcommon import keys
from twcommon.telemetry import TelemetryConfig, build_signals, heartbeat_state

from .model import RiskConfig, Signals, score

STRATEGIES = {
    "S1": {"periodic": None, "events": False, "hb_sweep": None},
    "S2": {"periodic": 5.0, "events": False, "hb_sweep": None},
    "S3": {"periodic": 30.0, "events": False, "hb_sweep": None},
    "S4": {"periodic": None, "events": True, "hb_sweep": None},
    "S5": {"periodic": None, "events": True, "hb_sweep": 5.0},
}


def load_risk_config(r) -> RiskConfig:
    raw = r.get(keys.CONFIG_RISK)
    cfg = RiskConfig()
    if raw:
        for k, v in json.loads(raw).items():
            if k in {f.name for f in fields(RiskConfig)}:
                if isinstance(v, dict):
                    getattr(cfg, k).update(v)          # partial override of weights/points
                else:
                    setattr(cfg, k, v)
    return cfg


def save_risk_config(r, overrides: dict) -> RiskConfig:
    r.set(keys.CONFIG_RISK, json.dumps(overrides))
    return load_risk_config(r)


def evaluate_session(r, sid: str, now: float, *, rcfg: RiskConfig, tcfg: TelemetryConfig,
                     trigger: str, request_device: str | None = None) -> dict:
    snap = build_signals(r, sid, now, tcfg, request_device=request_device)
    prev_raw = r.hget(keys.risk(sid), "score")
    prev = float(prev_raw) if prev_raw is not None else None
    res = score(Signals(**snap), rcfg, prev)
    out = res.to_dict()
    out.update({"sid": sid, "ts": now, "trigger": trigger, "signals": snap,
                "explanation": res.explain(), "prev": prev})
    r.hset(keys.risk(sid), mapping={
        "score": out["score"], "raw": out["raw"], "override": res.override or "",
        "groups": json.dumps(out["groups"]), "contributions": json.dumps(out["contributions"]),
        "signals": json.dumps(snap), "explanation": out["explanation"], "ts": now, "trigger": trigger,
    })
    r.expire(keys.risk(sid), int(tcfg.retention_s))
    r.xadd(keys.RISK_UPDATES, {"sid": sid, "score": out["score"], "prev": "" if prev is None else prev,
                               "override": res.override or "", "ts": f"{now:.3f}", "trigger": trigger},
           maxlen=100_000)
    return out


def cached_risk(r, sid: str) -> dict | None:
    h = r.hgetall(keys.risk(sid))
    if not h:
        return None
    return {"sid": sid, "score": float(h["score"]), "raw": float(h["raw"]),
            "override": h.get("override") or None, "groups": json.loads(h["groups"]),
            "contributions": json.loads(h["contributions"]), "explanation": h.get("explanation"),
            "ts": float(h["ts"]), "trigger": h.get("trigger")}


def active_sessions(r, now: float, tcfg: TelemetryConfig) -> list[str]:
    return list(r.zrangebyscore(keys.ACTIVE_SESSIONS, now - tcfg.retention_s, "+inf"))


def sweep(r, now: float, *, rcfg: RiskConfig, tcfg: TelemetryConfig, trigger: str) -> int:
    n = 0
    for sid in active_sessions(r, now, tcfg):
        if not r.exists(keys.revoked(sid)):
            evaluate_session(r, sid, now, rcfg=rcfg, tcfg=tcfg, trigger=trigger)
            n += 1
    return n


def heartbeat_sweep(r, now: float, *, rcfg: RiskConfig, tcfg: TelemetryConfig,
                    last_states: dict[str, str]) -> int:
    """Re-evaluate sessions whose device heartbeat state changed since last sweep."""
    n = 0
    for sid in active_sessions(r, now, tcfg):
        dev = r.hget(keys.sess(sid), "bound_device")
        if not dev or dev == "-":
            continue
        state = heartbeat_state(r.hgetall(keys.device(dev)), now, tcfg)
        if last_states.get(sid) not in (None, state):
            evaluate_session(r, sid, now, rcfg=rcfg, tcfg=tcfg, trigger=f"heartbeat:{state}")
            n += 1
        last_states[sid] = state
    return n


def sids_for_event(r, ev: dict) -> list[str]:
    if ev.get("sid"):
        return [ev["sid"]]
    detail = json.loads(ev.get("detail") or "{}")
    if "device" in detail:
        return list(r.smembers(keys.device_sessions(detail["device"])))
    if "user" in detail:   # login failures: all live sessions of that user
        return [sid for sid in r.zrange(keys.ACTIVE_SESSIONS, 0, -1)
                if r.hget(keys.sess(sid), "user") == detail["user"]]
    return []


def config_dict(rcfg: RiskConfig, tcfg: TelemetryConfig) -> dict:
    return {"risk": asdict(rcfg), "telemetry": asdict(tcfg)}
