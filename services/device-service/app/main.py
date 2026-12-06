"""Device service = PIP-Device.

Holds the enrolled-device registry and receives signed heartbeats from device
agents. Posture is reported by the agent (simulated, controllable in the lab;
osquery-backed collection is a stretch goal). The service decides compliance
from the posture policy in deploy/devices.json and stores it in Redis, where
the risk engine reads it.
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

import redis
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

from twcommon import keys
from twcommon.device_proof import verify
from twcommon.telemetry import record_heartbeat

REGISTRY = json.loads(Path(os.getenv("TW_DEVICES", "/config/devices.json")).read_text(encoding="utf-8"))
R = redis.Redis.from_url(os.getenv("TW_REDIS_URL", "redis://redis:6379/0"), decode_responses=True)
app = FastAPI(title="TrustWatch Device Service")


class Posture(BaseModel):
    disk_encryption: bool = True
    firewall: bool = True
    av_running: bool = True
    os_patch_age_days: int = 0
    os: str = "ubuntu-24.04"


def is_compliant(p: Posture, policy: dict) -> tuple[bool, list[str]]:
    failed = []
    if policy.get("disk_encryption") and not p.disk_encryption:
        failed.append("disk_encryption")
    if policy.get("firewall") and not p.firewall:
        failed.append("firewall")
    if policy.get("av_running") and not p.av_running:
        failed.append("av_running")
    if p.os_patch_age_days > policy.get("max_patch_age_days", 10**6):
        failed.append("os_patch_age")
    return not failed, failed


@app.on_event("startup")
def load_registry():
    # Only the enrollment facts go to Redis; posture/heartbeat arrive from the agent.
    for dev_id, d in REGISTRY["devices"].items():
        R.hset(keys.device_enroll(dev_id), mapping={"owner": d["owner"], "managed": int(d["managed"]),
                                                         "secret": d["secret"]})


@app.get("/healthz")
def healthz():
    R.ping()
    return {"status": "ok", "devices": len(REGISTRY["devices"])}


@app.post("/heartbeat/{device_id}")
def heartbeat(device_id: str, posture: Posture, x_device_proof: str | None = Header(default=None)):
    d = REGISTRY["devices"].get(device_id)
    now = time.time()
    if not d:
        raise HTTPException(404, "device not enrolled")
    if not verify(d["secret"], x_device_proof, "POST", f"/heartbeat/{device_id}", now):
        raise HTTPException(401, "bad device proof")
    compliant, failed = is_compliant(posture, REGISTRY["compliance"])
    events = record_heartbeat(R, device_id, managed=d["managed"], compliant=compliant,
                              posture=posture.model_dump() | {"failed": failed}, now=now)
    return {"device_id": device_id, "managed": d["managed"], "compliant": compliant,
            "failed": failed, "events": events}


@app.get("/devices/{device_id}")
def get_device(device_id: str):
    h = R.hgetall(keys.device(device_id))
    if not h:
        raise HTTPException(404, "no heartbeat yet")
    return h | {"posture": json.loads(h.get("posture", "{}"))}
