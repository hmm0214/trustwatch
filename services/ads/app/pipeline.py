"""ADS decision pipeline (transport-independent, injectable for tests).

Mode A: token -> RBAC (OPA) -> verdict.
Mode B: token -> deny-list -> device proof -> PIP telemetry -> risk (per
strategy) -> OPA (RBAC + ABAC + risk bands) -> session action via the
Session Controller -> verdict.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Callable, Protocol

from twcommon import keys
from twcommon.device_proof import verify as verify_proof
from twcommon.telemetry import ACR_TO_LOA, TelemetryConfig, record_denied, record_request

from .resources import Resource


class RiskClient(Protocol):
    def evaluate(self, sid: str, device: str | None) -> dict: ...


class PolicyClient(Protocol):
    def decide(self, opa_input: dict) -> dict: ...


class ControllerClient(Protocol):
    def act(self, action: str, sid: str, reason: str) -> None: ...


@dataclass
class Deps:
    mode: str
    strategy: str
    redis: object | None
    risk: RiskClient | None
    policy: PolicyClient
    controller: ControllerClient | None
    tcfg: TelemetryConfig = field(default_factory=TelemetryConfig)
    clock: Callable[[], float] = time.time


@dataclass
class Verdict:
    decision: str
    status: int
    reasons: list[str]
    audit: dict


def _verified_device(d: Deps, claims: dict, device_id: str | None, proof: str | None,
                     method: str, path: str, now: float) -> tuple[str | None, str]:
    if not device_id:
        return None, "absent"
    enroll = d.redis.hgetall(keys.device_enroll(device_id))
    if not enroll:
        return None, "not_enrolled"
    if enroll.get("owner") != claims.get("preferred_username"):
        return None, "owner_mismatch"
    if not verify_proof(enroll.get("secret"), proof, method, path, now):
        return None, "bad_proof"
    return device_id, "verified"


def _cached_risk(d: Deps, sid: str) -> dict | None:
    h = d.redis.hgetall(keys.risk(sid))
    if not h:
        return None
    return {"score": float(h["score"]), "override": h.get("override") or None, "ts": float(h["ts"]),
            "trigger": h.get("trigger"), "signals": json.loads(h.get("signals") or "{}"),
            "explanation": h.get("explanation")}


def _risk_for(d: Deps, sid: str, device: str | None, sensitivity: int,
              events: list[str]) -> tuple[dict, str]:
    s = d.strategy
    # S4/S5: a request that itself produced new PIP evidence is evaluated inline,
    # otherwise the async event consumer would race the very request that caused it.
    new_evidence = s in ("S4", "S5") and any(e != "session_started" for e in events)
    fresh = s == "S1" or (s == "S5" and sensitivity >= 2) or new_evidence
    if not fresh:
        c = _cached_risk(d, sid)
        if c is not None:
            return c, "cache"
    return d.risk.evaluate(sid, device), "evaluated"


def decide(d: Deps, *, claims: dict | None, token_error: str | None, res: Resource | None,
           method: str, path: str, ip: str | None, ua: str | None,
           device_id: str | None, device_proof: str | None) -> Verdict:
    now = d.clock()
    t0 = time.perf_counter()
    audit: dict = {"mode": d.mode, "strategy": d.strategy if d.mode == "B" else None}
    roles = sorted((claims or {}).get("realm_access", {}).get("roles", []))
    sid = (claims or {}).get("sid") or (claims or {}).get("session_state")
    sensitivity = res.sensitivity if res else 0
    subject = {"authenticated": bool(claims), "roles": roles}
    if claims:
        acr = claims.get("acr")
        subject.update({"sub": claims["sub"], "username": claims.get("preferred_username"), "sid": sid,
                        "acr": acr, "loa": ACR_TO_LOA.get(str(acr), 1),
                        "auth_age_s": max(0.0, now - float(claims.get("auth_time") or now))})
    audit.update({"user": subject.get("username"), "sid": sid, "roles": roles, "acr": subject.get("acr")})

    if token_error:
        return Verdict("DENY", 401, [f"authn:{token_error}"], audit)

    opa_input: dict = {"subject": subject,
                       "resource": {"id": res.id if res else None, "path": path, "method": method},
                       "context": {"mode": d.mode, "ip": ip, "user_agent": ua}}

    if d.mode == "B" and claims and sid:
        if d.redis.exists(keys.revoked(sid)):
            audit["fast_path"] = "denylist"
            return Verdict("REVOKE", 401, ["session:revoked"], audit)

        dev, dev_status = _verified_device(d, claims, device_id, device_proof, method, path, now)
        audit.update({"device_claimed": device_id, "device": dev, "device_status": dev_status})
        events = record_request(d.redis, sid=sid, user=subject["username"], sub=subject["sub"],
                                acr=subject.get("acr"), auth_time=claims.get("auth_time"), device_id=dev,
                                ip=ip, ua=ua, now=now, cfg=d.tcfg)
        t_risk = time.perf_counter()
        risk, risk_src = _risk_for(d, sid, dev or "-", sensitivity, events)
        audit.update({"pip_events": events, "risk_ms": round((time.perf_counter() - t_risk) * 1000, 3),
                      "risk_source": risk_src, "risk_score": risk["score"], "risk_override": risk.get("override"),
                      "risk_age_s": round(now - float(risk.get("ts", now)), 3),
                      "risk_trigger": risk.get("trigger"), "risk_explanation": risk.get("explanation")})
        sig = risk.get("signals") or {}
        restricted = d.redis.get(keys.restricted(sid))
        # session-binding evidence: an MFA done in another context must not excuse this one
        binding_broken = bool(sig.get("device_mismatch") or sig.get("ua_changed")
                              or sig.get("concurrent_contexts", 1) >= 2)
        opa_input["risk"] = {"score": risk["score"], "override": risk.get("override"),
                             "binding_broken": binding_broken}
        opa_input["device"] = {"registered": sig.get("device_registered", False),
                               "managed": sig.get("device_managed", False),
                               "compliant": sig.get("device_compliant", False),
                               "heartbeat": sig.get("heartbeat", "NONE"),
                               "heartbeat_age_s": sig.get("heartbeat_age_s", 1e9)}
        opa_input["session"] = {"revoked": False,
                                "restricted_max": int(restricted) if restricted is not None else None}

    t_opa = time.perf_counter()
    try:
        result = d.policy.decide(opa_input)
    except Exception as e:            # fail closed
        result = {"decision": "DENY", "allow": False, "session_action": "none",
                  "reasons": [f"pdp:unavailable:{type(e).__name__}"]}
    audit["opa_ms"] = round((time.perf_counter() - t_opa) * 1000, 3)
    decision = result.get("decision", "DENY")
    reasons = list(result.get("reasons", []))
    allow = bool(result.get("allow", decision in ("ALLOW", "MONITOR")))
    audit.update({"r_eff": result.get("r_eff"), "session_action": result.get("session_action", "none")})

    action = result.get("session_action", "none")
    if d.mode == "B" and sid and action in ("revoke", "restrict") and d.controller:
        t_sc = time.perf_counter()
        try:
            d.controller.act(action, sid, ",".join(reasons))
            audit["enforced"] = action
        except Exception as e:
            audit["enforced"] = f"error:{type(e).__name__}"
            if action == "revoke":     # PA unreachable: still deny-list locally so PEP blocks
                d.redis.set(keys.revoked(sid), json.dumps({"ts": now, "reason": "ads_fallback"}), ex=36000)
        audit["sc_ms"] = round((time.perf_counter() - t_sc) * 1000, 3)

    if allow:
        status = 200
    elif decision in ("STEP_UP", "REVOKE"):
        status = 401
    elif decision == "DENY" and "authn:required" in reasons:
        status = 401
    else:
        status = 403
    if d.mode == "B" and sid and status == 403:   # step-up challenges are not "denials"
        record_denied(d.redis, sid, now)
    audit["pipeline_ms"] = round((time.perf_counter() - t0) * 1000, 3)
    return Verdict(decision, status, reasons, audit)
