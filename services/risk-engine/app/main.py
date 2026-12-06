"""Risk Engine (Policy Engine, scoring half). OPA makes the decision."""
from __future__ import annotations

import logging
import os
import threading
import time

import redis
from fastapi import Body, FastAPI, HTTPException

from twcommon import keys
from twcommon.telemetry import TelemetryConfig

from . import kc_events
from .service import (STRATEGIES, cached_risk, config_dict, evaluate_session, heartbeat_sweep,
                      load_risk_config, save_risk_config, sids_for_event, sweep)

STRATEGY = os.getenv("TW_REEVAL", "S5").upper()
MODE = os.getenv("TW_MODE", "B").upper()
R = redis.Redis.from_url(os.getenv("TW_REDIS_URL", "redis://redis:6379/0"), decode_responses=True)
TCFG = TelemetryConfig()
log = logging.getLogger("risk-engine")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")

app = FastAPI(title="TrustWatch Risk Engine")


def now() -> float:
    return time.time()


@app.get("/healthz")
def healthz():
    R.ping()
    return {"status": "ok", "strategy": STRATEGY, "mode": MODE}


@app.post("/evaluate/{sid}")
def evaluate(sid: str, trigger: str = "request", device: str | None = None):
    if not R.exists(keys.sess(sid)):
        raise HTTPException(404, "unknown session")
    return evaluate_session(R, sid, now(), rcfg=load_risk_config(R), tcfg=TCFG,
                            trigger=trigger, request_device=device)


@app.get("/risk/{sid}")
def get_risk(sid: str):
    c = cached_risk(R, sid)
    if c is None:
        raise HTTPException(404, "no risk computed yet")
    return c


@app.get("/config")
def get_config():
    return config_dict(load_risk_config(R), TCFG) | {"strategy": STRATEGY}


@app.put("/config")
def put_config(overrides: dict = Body(...)):
    """Hot-swap weights/points/alpha/aggregation for sensitivity sweeps."""
    return config_dict(save_risk_config(R, overrides), TCFG)


# ------------------------------------------------------------------ workers
def _loop(name: str, period: float, fn):
    def run():
        while True:
            t = time.time()
            try:
                fn()
            except Exception:  # keep worker alive; failure is logged
                log.exception("worker %s failed", name)
            time.sleep(max(0.0, period - (time.time() - t)))
    threading.Thread(target=run, name=name, daemon=True).start()


def _event_consumer():
    last_id = "$"
    while True:
        try:
            resp = R.xread({keys.EVENTS: last_id}, block=5000, count=100)
            for _, entries in resp or []:
                for eid, ev in entries:
                    last_id = eid
                    rcfg = load_risk_config(R)
                    for sid in sids_for_event(R, ev):
                        evaluate_session(R, sid, now(), rcfg=rcfg, tcfg=TCFG, trigger=f"event:{ev['type']}")
        except Exception:
            log.exception("event consumer failed")
            time.sleep(1)


@app.on_event("startup")
def start_workers():
    kc_events.start(R)   # PIP-identity ingestion runs in every mode B strategy
    if MODE != "B":
        return
    plan = STRATEGIES[STRATEGY]
    if plan["periodic"]:
        _loop("periodic", plan["periodic"],
              lambda: sweep(R, now(), rcfg=load_risk_config(R), tcfg=TCFG, trigger=f"periodic:{STRATEGY}"))
    if plan["events"]:
        threading.Thread(target=_event_consumer, name="events", daemon=True).start()
    if plan["hb_sweep"]:
        states: dict[str, str] = {}
        _loop("hb_sweep", plan["hb_sweep"],
              lambda: heartbeat_sweep(R, now(), rcfg=load_risk_config(R), tcfg=TCFG, last_states=states))
    log.info("risk-engine started: mode=%s strategy=%s %s", MODE, STRATEGY, plan)
