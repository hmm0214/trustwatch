"""PIP-identity: ingest Keycloak LOGIN_ERROR events into Redis.

Polls the Keycloak Admin REST API with the trustwatch-controller service
account (view-events). Polling adds up to POLL_S of detection delay; this is
measured as part of MTTD. A Keycloak event-listener SPI pushing webhooks is
the stretch alternative.
"""
from __future__ import annotations

import logging
import os
import threading
import time

import httpx

from twcommon.telemetry import record_login_failure

BASE = os.getenv("TW_KC_BASE", "http://kc.tw.lab:8080")
REALM = os.getenv("TW_KC_REALM", "trustwatch")
CLIENT_ID = os.getenv("TW_KC_CLIENT_ID", "trustwatch-controller")
CLIENT_SECRET = os.getenv("TW_KC_CLIENT_SECRET", "")
POLL_S = float(os.getenv("TW_KC_POLL_S", "1.0"))
log = logging.getLogger("kc-events")


class KeycloakAdmin:
    def __init__(self, client: httpx.Client | None = None):
        self.c = client or httpx.Client(timeout=5.0)
        self._token, self._exp = None, 0.0

    def token(self) -> str:
        if not self._token or time.time() > self._exp - 15:
            r = self.c.post(f"{BASE}/realms/{REALM}/protocol/openid-connect/token", data={
                "grant_type": "client_credentials", "client_id": CLIENT_ID, "client_secret": CLIENT_SECRET})
            r.raise_for_status()
            body = r.json()
            self._token, self._exp = body["access_token"], time.time() + body.get("expires_in", 60)
        return self._token

    def events(self, types: list[str], max_results: int = 200) -> list[dict]:
        params = [("type", t) for t in types] + [("max", str(max_results))]
        r = self.c.get(f"{BASE}/admin/realms/{REALM}/events", params=params,
                       headers={"Authorization": f"Bearer {self.token()}"})
        r.raise_for_status()
        return r.json()


def ingest(r, events: list[dict], seen: set[str], since_ms: int) -> int:
    n = 0
    for e in events:
        eid = e.get("id") or f'{e.get("time")}-{e.get("userId")}-{e.get("ipAddress")}'
        if eid in seen or e.get("time", 0) < since_ms:
            continue
        seen.add(eid)
        username = (e.get("details") or {}).get("username")
        if username:
            record_login_failure(r, username, e["time"] / 1000.0)
            n += 1
    return n


def start(r) -> None:
    if not CLIENT_SECRET:
        log.warning("TW_KC_CLIENT_SECRET not set: Keycloak event ingestion disabled")
        return

    def run():
        kc, seen = KeycloakAdmin(), set()
        since_ms = int(time.time() * 1000) - 600_000
        while True:
            try:
                ingest(r, kc.events(["LOGIN_ERROR"]), seen, since_ms)
                if len(seen) > 50_000:
                    seen.clear()
                    since_ms = int(time.time() * 1000) - 60_000
            except Exception:
                log.exception("keycloak event poll failed")
            time.sleep(POLL_S)

    threading.Thread(target=run, name="kc-events", daemon=True).start()
