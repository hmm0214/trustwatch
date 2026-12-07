"""Session Controller = Policy Administrator (NIST SP 800-207).

Turns decisions into state that the PEP path enforces on the very next request:
  REVOKE   -> tw:revoked:<sid> (deny-list, TTL >= token lifetime)
              + Keycloak: delete the user session (no refresh, no SSO re-use)
  RESTRICT -> tw:restricted:<sid> = max sensitivity allowed, until step-up
Proactive path: consumes tw:risk-updates (risk re-scored by events/periodic
sweeps), asks OPA's session policy, enforces without waiting for a request.

A REVOKE log line alone is not evidence: experiments verify with probe
requests that the PEP rejects the session afterwards.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Protocol

from twcommon import keys


class IdP(Protocol):
    def delete_session(self, sid: str) -> bool: ...


class SessionPolicy(Protocol):
    def action(self, risk: dict) -> str: ...


@dataclass
class ControllerConfig:
    revoke_ttl_s: int = 36000          # >= Keycloak SSO max lifespan: sid can never come back
    restrict_ttl_s: int = 36000
    restrict_max_sensitivity: int = 0       # public only until step-up (see authz.rego)


def _log(r, sid: str, action: str, now: float, **detail) -> dict:
    rec = {"sid": sid, "action": action, "ts": f"{now:.3f}", "detail": json.dumps(detail, separators=(",", ":"))}
    r.xadd(keys.ENFORCEMENT, rec, maxlen=100_000)
    return {"sid": sid, "action": action, "ts": now, **detail}


def revoke(r, idp: IdP | None, sid: str, now: float, *, reason: str, source: str,
           cfg: ControllerConfig) -> dict:
    first = r.set(keys.revoked(sid), json.dumps({"ts": now, "reason": reason}), nx=True, ex=cfg.revoke_ttl_s)
    if not first:
        return {"sid": sid, "action": "revoke", "already": True}
    r.hset(keys.sess(sid), "status", "revoked")
    r.zrem(keys.ACTIVE_SESSIONS, sid)
    idp_ok = None
    if idp is not None:
        try:
            idp_ok = idp.delete_session(sid)
        except Exception as e:      # deny-list already blocks; IdP failure is logged, not fatal
            idp_ok = f"error:{type(e).__name__}"
    return _log(r, sid, "revoke", now, reason=reason, source=source, idp_logout=idp_ok)


def restrict(r, sid: str, now: float, *, reason: str, source: str, cfg: ControllerConfig) -> dict:
    if r.exists(keys.revoked(sid)):
        return {"sid": sid, "action": "restrict", "skipped": "revoked"}
    first = r.set(keys.restricted(sid), cfg.restrict_max_sensitivity, nx=True, ex=cfg.restrict_ttl_s)
    if not first:
        return {"sid": sid, "action": "restrict", "already": True}
    r.hset(keys.sess(sid), "status", "restricted")
    return _log(r, sid, "restrict", now, reason=reason, source=source,
                max_sensitivity=cfg.restrict_max_sensitivity)


def clear_restriction(r, sid: str, now: float, *, reason: str) -> dict | None:
    if r.delete(keys.restricted(sid)):
        r.hset(keys.sess(sid), "status", "active")
        return _log(r, sid, "unrestrict", now, reason=reason)
    return None


def handle_risk_update(r, idp: IdP | None, policy: SessionPolicy, upd: dict, now: float,
                       cfg: ControllerConfig) -> dict | None:
    sid = upd["sid"]
    if r.exists(keys.revoked(sid)):
        return None
    risk = {"score": float(upd["score"]), "override": upd.get("override") or None}
    act = policy.action(risk)
    reason = f"risk={risk['score']}" + (f" override={risk['override']}" if risk["override"] else "")
    source = f"proactive:{upd.get('trigger', '')}"
    if act == "revoke":
        return revoke(r, idp, sid, now, reason=reason, source=source, cfg=cfg)
    if act == "restrict":
        return restrict(r, sid, now, reason=reason, source=source, cfg=cfg)
    return None


def handle_pip_event(r, ev: dict, now: float) -> dict | None:
    """A successful step-up (LoA raised in the same session) lifts a restriction."""
    if ev.get("type") == "acr_changed" and ev.get("sid"):
        sess = r.hgetall(keys.sess(ev["sid"]))
        if sess.get("acr") == "gold":
            return clear_restriction(r, ev["sid"], now, reason="step_up_completed")
    return None
