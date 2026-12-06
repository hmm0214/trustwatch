import json
import sys
from pathlib import Path

import fakeredis
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.kc_events import ingest  # noqa: E402
from app.service import (cached_risk, evaluate_session, heartbeat_sweep, load_risk_config,  # noqa: E402
                         save_risk_config, sids_for_event, sweep)
from twcommon import keys  # noqa: E402
from twcommon.telemetry import TelemetryConfig, record_heartbeat, record_request  # noqa: E402

T0 = 1_800_000_000.0
TCFG = TelemetryConfig()


@pytest.fixture
def r():
    return fakeredis.FakeRedis(decode_responses=True)


def start_session(r, sid="s1", dev="dev-a", ip="10.10.0.5", now=T0):
    record_heartbeat(r, dev, managed=True, compliant=True, posture={}, now=now)
    record_request(r, sid=sid, user="alice", sub="u1", acr="gold", auth_time=now, device_id=dev,
                   ip=ip, ua="FF", now=now, cfg=TCFG)


def test_evaluate_stores_and_publishes(r):
    start_session(r)
    out = evaluate_session(r, "s1", T0, rcfg=load_risk_config(r), tcfg=TCFG, trigger="request")
    assert out["score"] == 0 and out["prev"] is None
    c = cached_risk(r, "s1")
    assert c["score"] == 0 and c["trigger"] == "request"
    upd = r.xrange(keys.RISK_UPDATES)
    assert upd[-1][1]["sid"] == "s1"


def test_posture_change_found_by_periodic_sweep(r):
    start_session(r)
    evaluate_session(r, "s1", T0, rcfg=load_risk_config(r), tcfg=TCFG, trigger="request")
    record_heartbeat(r, "dev-a", managed=True, compliant=False, posture={}, now=T0 + 3)
    assert sweep(r, T0 + 5, rcfg=load_risk_config(r), tcfg=TCFG, trigger="periodic") == 1
    c = cached_risk(r, "s1")
    assert c["score"] > 0
    assert any(x["rule"] == "D.noncompliant" for x in c["contributions"])


def test_heartbeat_sweep_only_on_state_change(r):
    start_session(r)
    states = {}
    rc = load_risk_config(r)
    assert heartbeat_sweep(r, T0 + 1, rcfg=rc, tcfg=TCFG, last_states=states) == 0   # first look
    assert heartbeat_sweep(r, T0 + 5, rcfg=rc, tcfg=TCFG, last_states=states) == 0   # still FRESH
    assert heartbeat_sweep(r, T0 + 20, rcfg=rc, tcfg=TCFG, last_states=states) == 1  # -> STALE
    assert cached_risk(r, "s1")["trigger"] == "heartbeat:STALE"


def test_event_routing(r):
    start_session(r)
    assert sids_for_event(r, {"sid": "s1"}) == ["s1"]
    assert sids_for_event(r, {"sid": "", "detail": json.dumps({"device": "dev-a"})}) == ["s1"]
    assert sids_for_event(r, {"sid": "", "detail": json.dumps({"user": "alice"})}) == ["s1"]
    assert sids_for_event(r, {"sid": "", "detail": json.dumps({"user": "bob"})}) == []


def test_revoked_sessions_skipped_by_sweep(r):
    start_session(r)
    r.set(keys.revoked("s1"), "1")
    assert sweep(r, T0 + 1, rcfg=load_risk_config(r), tcfg=TCFG, trigger="p") == 0


def test_hot_config_override(r):
    cfg = save_risk_config(r, {"alpha": 0.2, "aggregation": "weighted", "weights": {"device": 0.5}})
    assert cfg.alpha == 0.2 and cfg.aggregation == "weighted"
    assert cfg.weights["device"] == 0.5 and cfg.weights["session"] == 0.30   # partial merge


def test_keycloak_failures_ingested_once(r):
    evs = [{"id": "e1", "time": int(T0 * 1000), "details": {"username": "alice"}},
           {"id": "e2", "time": int(T0 * 1000) + 5, "details": {"username": "alice"}}]
    seen = set()
    assert ingest(r, evs, seen, since_ms=0) == 2
    assert ingest(r, evs, seen, since_ms=0) == 0
    assert r.zcard(keys.login_fail("alice")) == 2
