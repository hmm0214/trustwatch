"""Access Decision Service (ADS) — HTTP adapter for the PEP's auth_request.

    200 -> allowed (ALLOW, MONITOR, RESTRICT on a low-sensitivity resource)
    401 -> STEP_UP / REVOKE / missing or bad token  (PEP adds WWW-Authenticate)
    403 -> DENY / RESTRICT                          (PEP returns 403)

The pipeline itself lives in pipeline.py.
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

from .pipeline import Deps, decide
from .resources import load_resources, match_resource

MODE = os.getenv("TW_MODE", "A").upper()
STRATEGY = os.getenv("TW_REEVAL", "S5").upper()
ISSUER = os.environ["TW_ISSUER"]
AUDIENCE = os.getenv("TW_AUDIENCE", "trustwatch-api")
OPA_URL = os.getenv("TW_OPA_URL", "http://opa:8181/v1/data/trustwatch/authz/result")
RISK_URL = os.getenv("TW_RISK_URL", "http://risk-engine:8000")
SC_URL = os.getenv("TW_SC_URL", "http://session-controller:8000")
RESOURCES = load_resources(os.getenv("TW_RESOURCES", "/config/data.json"))
AUDIT_FILE = Path(os.getenv("TW_AUDIT_FILE", "/var/log/trustwatch/ads-decisions.jsonl"))
STEP_UP_ACR = os.getenv("TW_STEP_UP_ACR", "gold")

log = logging.getLogger("ads")
logging.basicConfig(level=logging.INFO, format="%(message)s")
app = FastAPI(title="TrustWatch ADS")
_jwks = jwt.PyJWKClient(f"{ISSUER}/protocol/openid-connect/certs", cache_keys=True, lifespan=300)
_audit_lock = threading.Lock()
AUDIT_FILE.parent.mkdir(parents=True, exist_ok=True)


class HttpRisk:
    def __init__(self):
        self.c = httpx.Client(base_url=RISK_URL, timeout=2.0)

    def evaluate(self, sid: str, device: str | None) -> dict:
        r = self.c.post(f"/evaluate/{sid}", params={"trigger": "request", "device": device or "-"})
        r.raise_for_status()
        return r.json()


class HttpOpa:
    def __init__(self):
        self.c = httpx.Client(timeout=2.0)

    def decide(self, opa_input: dict) -> dict:
        r = self.c.post(OPA_URL, json={"input": opa_input})
        r.raise_for_status()
        return r.json().get("result") or {}


class HttpController:
    def __init__(self):
        self.c = httpx.Client(base_url=SC_URL, timeout=3.0)

    def act(self, action: str, sid: str, reason: str) -> None:
        self.c.post(f"/{action}/{sid}", json={"reason": reason, "source": "ads"}).raise_for_status()


def _deps() -> Deps:
    if MODE != "B":
        return Deps(mode=MODE, strategy=STRATEGY, redis=None, risk=None, policy=HttpOpa(), controller=None)
    import redis
    return Deps(mode=MODE, strategy=STRATEGY,
                redis=redis.Redis.from_url(os.getenv("TW_REDIS_URL", "redis://redis:6379/0"),
                                           decode_responses=True),
                risk=HttpRisk(), policy=HttpOpa(), controller=HttpController())


DEPS = _deps()


def audit(rec: dict) -> None:
    line = json.dumps(rec, separators=(",", ":"), ensure_ascii=False, default=str)
    with _audit_lock, AUDIT_FILE.open("a", encoding="utf-8") as f:
        f.write(line + "\n")
    log.info(line)


def verify_token(authz_header: str | None) -> tuple[dict | None, str | None]:
    if not authz_header:
        return None, None
    scheme, _, token = authz_header.partition(" ")
    if scheme.lower() != "bearer" or not token:
        return None, "malformed_authorization"
    try:
        key = _jwks.get_signing_key_from_jwt(token).key
        return jwt.decode(token, key, algorithms=["RS256"], audience=AUDIENCE, issuer=ISSUER,
                          options={"require": ["exp", "iat", "sub"]}, leeway=5), None
    except jwt.ExpiredSignatureError:
        return None, "token_expired"
    except jwt.PyJWTError as e:
        return None, f"token_invalid:{type(e).__name__}"


@app.get("/healthz")
def healthz() -> dict:
    return {"status": "ok", "mode": MODE, "strategy": STRATEGY}


@app.get("/authz")
def authz(request: Request) -> Response:
    t0 = time.perf_counter()
    h = request.headers
    request_id = h.get("x-request-id") or uuid.uuid4().hex
    path = h.get("x-original-uri", "/")
    method = h.get("x-original-method", "GET")
    ip = h.get("x-real-ip")
    claims, token_error = verify_token(h.get("authorization"))
    res = match_resource(RESOURCES, path)

    v = decide(DEPS, claims=claims, token_error=token_error, res=res, method=method, path=path, ip=ip,
               ua=h.get("user-agent"), device_id=h.get("x-device-id"), device_proof=h.get("x-device-proof"))

    headers = {"X-TW-Decision": v.decision, "X-TW-Reasons": ",".join(v.reasons), "X-TW-Request-Id": request_id}
    if claims:
        roles = ",".join(v.audit.get("roles", []))
        headers["X-TW-User"] = f'{claims.get("preferred_username")};roles={roles}'
    if v.audit.get("risk_score") is not None:
        headers["X-TW-Risk"] = str(v.audit["risk_score"])
    if v.status == 401:
        if v.decision == "STEP_UP":
            headers["WWW-Authenticate"] = (f'Bearer error="insufficient_user_authentication", '
                                           f'acr_values="{STEP_UP_ACR}", max_age=0')
        elif token_error:
            headers["WWW-Authenticate"] = f'Bearer error="invalid_token", error_description="{token_error}"'
        elif v.decision == "REVOKE":
            headers["WWW-Authenticate"] = 'Bearer error="invalid_token", error_description="session_revoked"'
        else:
            headers["WWW-Authenticate"] = 'Bearer realm="trustwatch"'

    audit({"ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"), "epoch": time.time(),
           "component": "ads", "event": "decision", "request_id": request_id, "ip": ip, "method": method,
           "path": path, "resource": res.id if res else None, "sensitivity": res.sensitivity if res else None,
           "user_agent": h.get("user-agent"), "decision": v.decision, "reasons": v.reasons,
           "http_status": v.status, **v.audit, "total_ms": round((time.perf_counter() - t0) * 1000, 3)})
    return Response(status_code=v.status, headers=headers)
