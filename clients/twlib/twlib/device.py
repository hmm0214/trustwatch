"""Simulated device agent (controllable posture + heartbeat thread).

Scenarios flip posture or stop the agent mid-session (A5, B3). Requests made
"from" this device carry X-Device-Id and an HMAC proof of possession.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

import httpx

REGISTRY = Path(os.getenv("TW_DEVICES", "/work/deploy/devices.json"))


@dataclass
class Posture:
    disk_encryption: bool = True
    firewall: bool = True
    av_running: bool = True
    os_patch_age_days: int = 3
    os: str = "ubuntu-24.04"


def _sign(secret: str, method: str, path: str, ts: int) -> str:
    mac = hmac.new(secret.encode(), f"{ts}.{method.upper()}.{path}".encode(), hashlib.sha256).hexdigest()
    return f"{ts}.{mac}"


@dataclass
class Device:
    device_id: str
    secret: str | None                      # None = attacker / unknown device (cannot sign)
    posture: Posture = field(default_factory=Posture)
    service_url: str = "http://device-service:8000"
    interval_s: float = 5.0
    _stop: threading.Event = field(default_factory=threading.Event, repr=False)
    _thread: threading.Thread | None = field(default=None, repr=False)
    heartbeats_sent: int = 0

    @classmethod
    def enrolled(cls, device_id: str, registry: Path = REGISTRY, **kw) -> "Device":
        reg = json.loads(registry.read_text(encoding="utf-8"))["devices"]
        return cls(device_id, reg[device_id]["secret"], **kw)

    @classmethod
    def rogue(cls, device_id: str = "dev-unknown") -> "Device":
        return cls(device_id, None)

    def headers(self, method: str, path: str) -> dict:
        h = {"X-Device-Id": self.device_id}
        if self.secret:
            h["X-Device-Proof"] = _sign(self.secret, method, path.split("?", 1)[0], int(time.time()))
        return h

    # --- agent ---------------------------------------------------------------
    def heartbeat_once(self, client: httpx.Client | None = None) -> dict:
        path = f"/heartbeat/{self.device_id}"
        c = client or httpx.Client(timeout=5.0)
        try:
            r = c.post(self.service_url + path, json=asdict(self.posture), headers=self.headers("POST", path))
            r.raise_for_status()
            self.heartbeats_sent += 1
            return r.json()
        finally:
            if client is None:
                c.close()

    def start_agent(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()

        def run():
            with httpx.Client(timeout=5.0) as c:
                while not self._stop.is_set():
                    try:
                        self.heartbeat_once(c)
                    except httpx.HTTPError:
                        pass
                    self._stop.wait(self.interval_s)

        self._thread = threading.Thread(target=run, name=f"agent-{self.device_id}", daemon=True)
        self._thread.start()

    def stop_agent(self) -> None:
        """Simulates the agent being killed (heartbeats stop, nothing is reported)."""
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=self.interval_s + 1)

    def degrade(self, **changes) -> None:
        """e.g. degrade(firewall=False); next heartbeat reports it."""
        for k, v in changes.items():
            setattr(self.posture, k, v)
