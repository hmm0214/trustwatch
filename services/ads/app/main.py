"""Access Decision Service (ADS).

Called by the PEP (Nginx auth_request) for every request. Role in NIST SP 800-207
terms: the PA-side orchestrator that gathers PIP data, asks the Policy Engine
(Risk Engine + OPA) for a decision and turns it into an HTTP verdict the PEP
enforces:

    200 -> ALLOW / MONITOR       (PEP forwards to the resource)
    401 -> STEP_UP / REVOKE / bad token (PEP returns 401 + WWW-Authenticate)
    403 -> DENY / RESTRICT       (PEP returns 403)

Week 1 implements mode A (baseline): JWT validation + RBAC via OPA.
"""
from __future__ import annotations

import json
import logging
import os
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import httpx
import jwt
from fastapi import FastAPI, Request, Response

from .resources import load_resources, match_resource

MODE = os.getenv("TW_MODE", "A").upper()
ISSUER = os.environ["TW_ISSUER"]
AUDIENCE = os.getenv("TW_AUDIENCE", "trustwatch-api")
OPA_URL = os.getenv("TW_OPA_URL", "http://opa:8181/v1/data/trustwatch/authz/result")
RESOURCES = load_resources(os.getenv("TW_RESOURCES", "/config/data.json"))
AUDIT_FILE = Path(os.getenv("TW_AUDIT_FILE", "/var/log/trustwatch/ads-decisions.jsonl"))

STATUS = {"ALLOW": 200, "MONITOR": 200, "STEP_UP": 401, "REVOKE": 401, "DENY": 403, "RESTRICT": 403}

log = logging.getLogger("ads")
logging.basicConfig(level=logging.INFO, format="%(message)s")

app = FastAPI(title="TrustWatch ADS")
_jwks = jwt.PyJWKClient(f"{ISSUER}/protocol/openid-connect/certs", cache_keys=True, lifespan=300)
_opa = httpx.Client(timeout=2.0)
_audit_lock = threading.Lock()
AUDIT_FILE.parent.mkdir(parents=True, exist_ok=True)


def audit(rec: dict) -> None:
    line = json.dumps(rec, separators=(",", ":"), ensure_ascii=False)
    with _audit_lock, AUDIT_FILE.open("a", encoding="utf-8") as f:
        f.write(line + "\n")
    log.info(line)


def verify_token(authz_header: str | None) -> tuple[dict | None, str | None]:
    """Returns (claims, error). No header -> (None, None) = anonymous."""
    if not authz_header:
        return None, None
    scheme, _, token = authz_header.partition(" ")
    if scheme.lower() != "bearer" or not token:
        return None, "malformed_authorization"
    try:
        key = _jwks.get_signing_key_from_jwt(token).key
        claims = jwt.decode(
            token, key, algorithms=["RS256"], audience=AUDIENCE, issuer=ISSUER,
            options={"require": ["exp", "iat", "sub"]}, leeway=5,
        )
        return claims, None
    except jwt.ExpiredSignatureError:
        return None, "token_expired"
    except jwt.PyJWTError as e:
        return None, f"token_invalid:{type(e).__name__}"


def subject_from(claims: dict | None) -> dict:
    if not claims:
        return {"authenticated": False, "roles": []}
    return {
        "authenticated": True,
        "sub": claims["sub"],
        "username": claims.get("preferred_username"),
        "roles": sorted(claims.get("realm_access", {}).get("roles", [])),
        "acr": claims.get("acr"),
        "auth_time": claims.get("auth_time"),
        "sid": claims.get("sid") or claims.get("session_state"),
        "jti": claims.get("jti"),
        "exp": claims.get("exp"),
    }


@app.get("/healthz")
def healthz() -> dict:
    return {"status": "ok", "mode": MODE}


@app.get("/authz")
def authz(request: Request) -> Response:
    t0 = time.perf_counter()
    h = request.headers
    request_id = h.get("x-request-id") or uuid.uuid4().hex
    path = h.get("x-original-uri", "/")
    method = h.get("x-original-method", "GET")
    client_ip = h.get("x-real-ip", request.client.host if request.client else None)

    claims, token_error = verify_token(h.get("authorization"))
    subject = subject_from(claims)
    res = match_resource(RESOURCES, path)

    opa_ms = None
    if token_error:
        decision, reasons = "DENY", [f"authn:{token_error}"]
        status = 401
    else:
        opa_input = {
            "subject": subject,
            "resource": {"id": res.id if res else None, "path": path, "method": method},
            "context": {"mode": MODE, "ip": client_ip, "user_agent": h.get("user-agent"),
                        "device_id": h.get("x-device-id")},
        }
        t1 = time.perf_counter()
        try:
            r = _opa.post(OPA_URL, json={"input": opa_input})
            r.raise_for_status()
            result = r.json().get("result") or {}
            decision = result.get("decision", "DENY")
            reasons = result.get("reasons", [])
        except httpx.HTTPError as e:  # fail closed
            decision, reasons = "DENY", [f"pdp:unavailable:{type(e).__name__}"]
        opa_ms = round((time.perf_counter() - t1) * 1000, 3)
        status = STATUS.get(decision, 403)
        # anonymous request to a protected resource -> 401 so clients know to log in
        if decision == "DENY" and "authn:required" in reasons:
            status = 401

    headers = {
        "X-TW-Decision": decision,
        "X-TW-Reasons": ",".join(reasons),
        "X-TW-Request-Id": request_id,
    }
    if subject["authenticated"]:
        headers["X-TW-User"] = f'{subject["username"]};roles={",".join(subject["roles"])}'
    if status == 401:
        if decision == "STEP_UP":
            headers["WWW-Authenticate"] = 'Bearer error="insufficient_user_authentication", acr_values="gold"'
        elif token_error:
            headers["WWW-Authenticate"] = f'Bearer error="invalid_token", error_description="{token_error}"'
        else:
            headers["WWW-Authenticate"] = 'Bearer realm="trustwatch"'

    audit({
        "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "component": "ads", "event": "decision", "request_id": request_id, "mode": MODE,
        "ip": client_ip, "method": method, "path": path,
        "resource": res.id if res else None, "sensitivity": res.sensitivity if res else None,
        "user": subject.get("username"), "sub": subject.get("sub"), "sid": subject.get("sid"),
        "roles": subject["roles"], "acr": subject.get("acr"), "device_id": h.get("x-device-id"),
        "user_agent": h.get("user-agent"),
        "decision": decision, "reasons": reasons, "http_status": status,
        "opa_ms": opa_ms, "total_ms": round((time.perf_counter() - t0) * 1000, 3),
    })
    return Response(status_code=status, headers=headers)
