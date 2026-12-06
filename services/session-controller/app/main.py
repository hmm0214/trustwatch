"""Session Controller service (Policy Administrator)."""
from __future__ import annotations

import logging
import os
import threading
import time

import httpx
import redis
from fastapi import Body, FastAPI

from twcommon import keys

from .controller import (ControllerConfig, clear_restriction, handle_pip_event, handle_risk_update,
                         restrict, revoke)

KC_BASE = os.getenv("TW_KC_BASE", "http://kc.tw.lab:8080")
REALM = os.getenv("TW_KC_REALM", "trustwatch")
CLIENT_ID = os.getenv("TW_KC_CLIENT_ID", "trustwatch-controller")
CLIENT_SECRET = os.getenv("TW_KC_CLIENT_SECRET", "")
OPA_SESSION_URL = os.getenv("TW_OPA_SESSION_URL", "http://opa:8181/v1/data/trustwatch/session/result")
MODE = os.getenv("TW_MODE", "B").upper()

R = redis.Redis.from_url(os.getenv("TW_REDIS_URL", "redis://redis:6379/0"), decode_responses=True)
CFG = ControllerConfig()
log = logging.getLogger("session-controller")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
app = FastAPI(title="TrustWatch Session Controller")


class KeycloakIdP:
    def __init__(self):
        self.c = httpx.Client(timeout=5.0)
        self._tok, self._exp = None, 0.0

    def _token(self) -> str:
        if not self._tok or time.time() > self._exp - 15:
            r = self.c.post(f"{KC_BASE}/realms/{REALM}/protocol/openid-connect/token", data={
                "grant_type": "client_credentials", "client_id": CLIENT_ID, "client_secret": CLIENT_SECRET})
            r.raise_for_status()
            b = r.json()
            self._tok, self._exp = b["access_token"], time.time() + b.get("expires_in", 60)
        return self._tok

    def delete_session(self, sid: str) -> bool:
        r = self.c.delete(f"{KC_BASE}/admin/realms/{REALM}/sessions/{sid}",
                          headers={"Authorization": f"Bearer {self._token()}"})
        return r.status_code in (204, 404)    # 404: already gone


class OpaSessionPolicy:
    def __init__(self):
        self.c = httpx.Client(timeout=2.0)

    def action(self, risk: dict) -> str:
        r = self.c.post(OPA_SESSION_URL, json={"input": {"risk": risk}})
        r.raise_for_status()
        return (r.json().get("result") or {}).get("action", "none")


IDP = KeycloakIdP() if CLIENT_SECRET else None
POLICY = OpaSessionPolicy()


@app.get("/healthz")
def healthz():
    R.ping()
    return {"status": "ok", "mode": MODE, "idp": IDP is not None}


@app.post("/revoke/{sid}")
def api_revoke(sid: str, body: dict = Body(default={})):
    return revoke(R, IDP, sid, time.time(), reason=body.get("reason", "api"),
                  source=body.get("source", "ads"), cfg=CFG)


@app.post("/restrict/{sid}")
def api_restrict(sid: str, body: dict = Body(default={})):
    return restrict(R, sid, time.time(), reason=body.get("reason", "api"),
                    source=body.get("source", "ads"), cfg=CFG)


@app.post("/unrestrict/{sid}")
def api_unrestrict(sid: str, body: dict = Body(default={})):
    return clear_restriction(R, sid, time.time(), reason=body.get("reason", "api")) or {"sid": sid, "noop": True}


def _consume():
    last = {keys.RISK_UPDATES: "$", keys.EVENTS: "$"}
    while True:
        try:
            for stream, entries in R.xread(last, block=5000, count=200) or []:
                for eid, msg in entries:
                    last[stream] = eid
                    now = time.time()
                    out = (handle_risk_update(R, IDP, POLICY, msg, now, CFG) if stream == keys.RISK_UPDATES
                           else handle_pip_event(R, msg, now))
                    if out:
                        log.info("enforced %s", out)
        except Exception:
            log.exception("consumer failed")
            time.sleep(1)


@app.on_event("startup")
def start():
    if MODE == "B":
        threading.Thread(target=_consume, name="consumer", daemon=True).start()
