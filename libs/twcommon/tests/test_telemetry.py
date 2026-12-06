"""PIP telemetry -> signal snapshot, using fakeredis and an injected clock."""
import fakeredis
import pytest

from twcommon import keys
from twcommon.telemetry import (TelemetryConfig, build_signals, record_denied, record_heartbeat,
                                record_login_failure, record_request, zone_of)

CFG = TelemetryConfig()
T0 = 1_800_000_000.0
TRUSTED_IP, REMOTE_IP, BAD_IP = "10.10.0.21", "172.16.0.21", "192.168.50.66"


@pytest.fixture
def r():
    return fakeredis.FakeRedis(decode_responses=True)


def req(r, now, *, sid="s1", dev="dev-alice", ip=TRUSTED_IP, ua="Firefox/133", acr="gold"):
    return record_request(r, sid=sid, user="alice", sub="u-1", acr=acr, auth_time=T0, device_id=dev,
                          ip=ip, ua=ua, now=now, cfg=CFG)


def hb(r, now, dev="dev-alice", managed=True, compliant=True):
    record_heartbeat(r, dev, managed=managed, compliant=compliant, posture={"fw": compliant}, now=now)


def test_zones():
    assert zone_of(TRUSTED_IP, CFG) == "TRUSTED"
    assert zone_of(REMOTE_IP, CFG) == "REMOTE"
    assert zone_of(BAD_IP, CFG) == "UNTRUSTED"
    assert zone_of("8.8.8.8", CFG) == "UNKNOWN"
    assert zone_of("garbage", CFG) == "UNKNOWN"


def test_clean_session(r):
    hb(r, T0)
    assert req(r, T0) == ["session_started"]
    for i in range(1, 5):
        req(r, T0 + i)
    s = build_signals(r, "s1", T0 + 5, CFG)
    assert s["loa"] == 2 and s["heartbeat"] == "FRESH" and s["device_managed"]
    assert s["concurrent_contexts"] == 1 and not s["ip_changed"] and not s["device_mismatch"]
    assert s["req_rate_10s"] == 5


def test_heartbeat_ages(r):
    hb(r, T0)
    req(r, T0)
    assert build_signals(r, "s1", T0 + 10, CFG)["heartbeat"] == "FRESH"
    assert build_signals(r, "s1", T0 + 30, CFG)["heartbeat"] == "STALE"
    assert build_signals(r, "s1", T0 + 120, CFG)["heartbeat"] == "MISSING"


def test_unregistered_device(r):
    req(r, T0, dev=None)
    s = build_signals(r, "s1", T0, CFG)
    assert not s["device_registered"] and s["heartbeat"] == "NONE"


def test_posture_change_emits_event(r):
    hb(r, T0)
    hb(r, T0 + 5, compliant=False)
    types = [e[1]["type"] for e in r.xrange(keys.EVENTS)]
    assert "posture_changed" in types


def test_legit_network_move_is_not_concurrency(r):
    """B1: same device, TRUSTED -> REMOTE; old context stops before the new one starts."""
    hb(r, T0)
    for i in range(5):
        req(r, T0 + i)
    ev = req(r, T0 + 6, ip=REMOTE_IP)
    assert "ip_changed" in ev and "zone_downgraded" in ev and "concurrent_use" not in ev
    s = build_signals(r, "s1", T0 + 8, CFG)
    assert s["concurrent_contexts"] == 1 and s["concurrent_ips"] == 1 and not s["device_mismatch"]


def test_token_replay_is_concurrency(r):
    """A3: victim and attacker use the same sid alternately."""
    hb(r, T0)
    req(r, T0)
    ev_attacker = req(r, T0 + 1, dev="dev-evil", ip=BAD_IP, ua="curl/8")
    ev_victim = req(r, T0 + 2)                            # victim keeps working -> overlap
    s = build_signals(r, "s1", T0 + 3, CFG)
    assert "device_mismatch" in ev_attacker
    assert "concurrent_use" in ev_victim
    assert s["concurrent_contexts"] == 2 and s["concurrent_ips"] == 2


def test_stolen_session_after_victim_left(r):
    """A2: attacker uses the sid later from another device/network; no overlap."""
    hb(r, T0)
    req(r, T0)
    req(r, T0 + 100, dev="dev-evil", ip=BAD_IP, ua="curl/8")
    s = build_signals(r, "s1", T0 + 101, CFG)
    assert s["device_mismatch"] and s["ip_changed"] and s["zone"] == "UNTRUSTED" and s["ua_changed"]
    assert s["concurrent_contexts"] == 1


def test_failed_logins_window(r):
    for i in range(4):
        record_login_failure(r, "alice", T0 + i)
    req(r, T0 + 10)
    assert build_signals(r, "s1", T0 + 11, CFG)["failed_logins_10m"] == 4
    assert build_signals(r, "s1", T0 + 700, CFG)["failed_logins_10m"] == 0


def test_deny_burst_and_revocation(r):
    req(r, T0)
    for i in range(6):
        record_denied(r, "s1", T0 + i)
    r.set(keys.revoked("s1"), "1")
    s = build_signals(r, "s1", T0 + 7, CFG)
    assert s["deny_burst_60s"] == 6 and s["sid_revoked"]


def test_step_up_raises_loa(r):
    req(r, T0, acr="silver")
    assert build_signals(r, "s1", T0, CFG)["loa"] == 1
    assert "acr_changed" in req(r, T0 + 1, acr="gold")
    assert build_signals(r, "s1", T0 + 1, CFG)["loa"] == 2
