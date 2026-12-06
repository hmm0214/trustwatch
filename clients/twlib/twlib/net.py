"""Zone-bound HTTP clients.

The runner container has one fixed IP in each client network. A ZoneClient
binds its source address to the runner's IP in that zone and talks to the
PEP's IP in the same zone, so the PEP sees a real source IP from the zone
(no spoofable headers). Addresses must match compose.yaml.
"""
from __future__ import annotations

import os

import httpx

from .device import Device

PEP_IPS = {"TRUSTED": "10.10.0.10", "REMOTE": "172.16.0.10", "UNTRUSTED": "192.168.50.10"}
RUNNER_IPS = {"TRUSTED": "10.10.0.100", "REMOTE": "172.16.0.100", "UNTRUSTED": "192.168.50.100"}
APP_HOST = os.getenv("TW_APP_HOST", "app.tw.lab")


class ZoneClient:
    def __init__(self, zone: str, *, token: str | None = None, device: Device | None = None,
                 user_agent: str = "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0", timeout: float = 10.0):
        self.zone, self.token, self.device = zone, token, device
        transport = httpx.HTTPTransport(local_address=RUNNER_IPS[zone])
        self.http = httpx.Client(base_url=f"http://{PEP_IPS[zone]}", transport=transport, timeout=timeout,
                                 headers={"Host": APP_HOST, "User-Agent": user_agent})

    def request(self, method: str, path: str, **kw) -> httpx.Response:
        headers = dict(kw.pop("headers", {}) or {})
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        if self.device:
            headers.update(self.device.headers(method, path))
        return self.http.request(method, path, headers=headers, **kw)

    def get(self, path: str, **kw) -> httpx.Response:
        return self.request("GET", path, **kw)

    def close(self) -> None:
        self.http.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
