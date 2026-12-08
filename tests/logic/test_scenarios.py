"""Attack (A1–A7) and benign (B1–B6) scenarios at logic level, mode A vs mode B.

Real ADS pipeline + risk engine + OPA policy, simulated clock, fakeredis.
The live versions (through Nginx/Keycloak) reuse the same expectations.
"""
import pytest

from harness import Lab, OpaServer

LAPTOP = {"alice": "dev-alice-laptop", "bob": "dev-bob-laptop", "carol": "dev-carol-laptop"}
ROGUE = dict(forge_device="dev-alice-laptop", ua="curl/8.5")   # copied device id, no device key


@pytest.fixture(scope="module")
def opa():
    s = OpaServer()
    yield s
    s.stop()


@pytest.fixture(params=["A", "B"])
def lab(request, opa):
    return Lab(opa, mode=request.param)


def B(opa, **kw):
    return Lab(opa, mode="B", **kw)


def user_on_laptop(lab, user, acr="gold"):
    lab.heartbeat(LAPTOP[user])
    return lab.login(user, acr=acr)


def ok(v):
    return v.status == 200


# ------------------------------------------------------------------ attacks
def test_a1_bruteforce_then_login(opa):
    for lab, expect_challenge in ((Lab(opa, mode="A"), False), (B(opa), True)):
        lab.login_failure("bob", 6)
        s = user_on_laptop(lab, "bob", acr="silver" if lab.mode == "B" else "gold")
        v = lab.request(s, "internal", device=LAPTOP["bob"])
        assert (v.decision == "STEP_UP") is expect_challenge, (lab.mode, v)


def test_a1_without_failures_is_not_challenged_on_internal(opa):
    lab = B(opa)
    s = user_on_laptop(lab, "bob", acr="silver")
    assert ok(lab.request(s, "internal", device=LAPTOP["bob"]))


@pytest.mark.parametrize("zone", ["UNTRUSTED", "REMOTE"])
def test_a2_stolen_session_other_device(lab, zone):
    s = user_on_laptop(lab, "alice")
    assert ok(lab.request(s, "internal", device=LAPTOP["alice"]))
    lab.clock.tick(120)                                   # victim gone; attacker replays later
    lab.heartbeat(LAPTOP["alice"])
    v = lab.request(s, "internal", zone=zone, **ROGUE)
    if lab.mode == "A":
        assert ok(v)                                      # baseline: valid JWT = access
    else:
        assert not ok(v) and v.decision in ("STEP_UP", "RESTRICT", "DENY", "REVOKE")


def test_a3_token_replay_concurrent(lab):
    s = user_on_laptop(lab, "alice")
    lab.request(s, "internal", device=LAPTOP["alice"])
    lab.clock.tick(1)
    lab.request(s, "internal", zone="UNTRUSTED", **ROGUE)
    lab.clock.tick(1)
    v_victim = lab.request(s, "internal", device=LAPTOP["alice"])   # overlap -> replay confirmed
    lab.clock.tick(1)
    probe = lab.request(s, "public", zone="UNTRUSTED", **ROGUE)     # enforcement probe
    if lab.mode == "A":
        assert ok(v_victim) and ok(probe)
    else:
        assert v_victim.decision == "REVOKE"
        assert probe.status == 401 and "session:revoked" in probe.reasons


def test_a3_replay_revoked_proactively_without_request(opa):
    lab = B(opa)
    s = user_on_laptop(lab, "alice")
    lab.request(s, "public", device=LAPTOP["alice"])
    lab.clock.tick(1)
    lab.request(s, "public", zone="UNTRUSTED", **ROGUE)
    lab.clock.tick(1)
    lab.request(s, "public", device=LAPTOP["alice"])
    acted = lab.background()
    assert any(a["action"] == "revoke" for a in acted) or lab.r.exists(f"tw:revoked:{s.sid}")


def test_a4_hijack_with_scanning_escalates(opa):
    lab = B(opa)
    s = user_on_laptop(lab, "bob")
    assert ok(lab.request(s, "sensitive", device=LAPTOP["bob"]))
    lab.clock.tick(60)
    lab.heartbeat(LAPTOP["bob"])
    outcomes = []
    for res in ["internal", "sensitive", "admin", "admin", "admin", "admin", "admin", "internal", "public"]:
        lab.clock.tick(1)
        outcomes.append(lab.request(s, res, zone="REMOTE", **ROGUE | {"forge_device": LAPTOP["bob"]}))
    assert not any(ok(v) for v in outcomes[:-1])
    assert outcomes[-1].decision in ("RESTRICT", "REVOKE", "STEP_UP", "MONITOR", "ALLOW")


def test_a5_posture_degradation_mid_session(lab):
    s = user_on_laptop(lab, "bob")
    assert ok(lab.request(s, "sensitive", device=LAPTOP["bob"]))
    lab.clock.tick(5)
    lab.heartbeat(LAPTOP["bob"], compliant=False)          # firewall disabled
    v = lab.request(s, "sensitive", device=LAPTOP["bob"])
    assert ok(v) if lab.mode == "A" else (v.decision == "DENY" and "device:noncompliant" in v.reasons)
    assert ok(lab.request(s, "public", device=LAPTOP["bob"]))


def test_a5_agent_killed_heartbeat_timeout(opa):
    lab = B(opa)
    s = user_on_laptop(lab, "bob")
    assert ok(lab.request(s, "sensitive", device=LAPTOP["bob"]))
    lab.clock.tick(90)                                      # no heartbeats for 90 s
    v = lab.request(s, "sensitive", device=LAPTOP["bob"])
    assert not ok(v) and "device:heartbeat_missing" in v.reasons
    assert ok(lab.request(s, "public", device=LAPTOP["bob"]))   # not revoked: missing data != attack


def test_a6_automation_burst(opa):
    lab = B(opa)
    s = user_on_laptop(lab, "alice", acr="silver")
    for _ in range(6):
        lab.request(s, "admin", device=LAPTOP["alice"])      # probing forbidden paths
    for _ in range(30):
        lab.clock.tick(0.25)
        lab.request(s, "public", device=LAPTOP["alice"])
    v = lab.request(s, "internal", device=LAPTOP["alice"])
    assert not ok(v)


def test_a7_admin_from_unmanaged_device(lab):
    lab.heartbeat("dev-carol-byod")
    s = lab.login("carol")
    v = lab.request(s, "admin", device="dev-carol-byod")
    assert ok(v) if lab.mode == "A" else (v.decision == "DENY" and "device:unmanaged" in v.reasons)


@pytest.mark.parametrize("zone", ["REMOTE", "UNTRUSTED"])
def test_a9_stolen_password_from_attacker_machine(opa, zone):
    """Mode B logs in at LoA1 (ADR-1); the attacker's own unregistered machine must not
    reach internal data on the password alone (ADR-8), whatever the risk score says."""
    lab = B(opa)
    s = lab.login("alice", acr="silver")
    v = lab.request(s, "internal", zone=zone, ua="Firefox/133")
    assert v.decision == "STEP_UP" and "device:unregistered_needs_mfa" in v.reasons
    assert ok(lab.request(s, "public", zone=zone, ua="Firefox/133"))


# ------------------------------------------------------------------ benign (false-positive set)
def test_b1_wifi_to_remote_same_device(opa):
    lab = B(opa)
    s = user_on_laptop(lab, "alice", acr="silver")
    for _ in range(3):
        lab.clock.tick(2)
        assert ok(lab.request(s, "internal", device=LAPTOP["alice"]))
    lab.clock.tick(5)
    lab.heartbeat(LAPTOP["alice"])
    for _ in range(3):
        lab.clock.tick(2)
        assert ok(lab.request(s, "internal", zone="REMOTE", device=LAPTOP["alice"]))


def test_b2_browser_update_minor_ua_change(opa):
    lab = B(opa)
    s = user_on_laptop(lab, "alice", acr="silver")
    assert ok(lab.request(s, "internal", device=LAPTOP["alice"], ua="Firefox/133"))
    lab.clock.tick(30)
    lab.heartbeat(LAPTOP["alice"])
    assert ok(lab.request(s, "internal", device=LAPTOP["alice"], ua="Firefox/134"))


def test_b3_short_heartbeat_gap(opa):
    lab = B(opa)
    s = user_on_laptop(lab, "alice", acr="silver")
    lab.clock.tick(30)                                      # STALE, not MISSING
    assert ok(lab.request(s, "internal", device=LAPTOP["alice"]))


def test_b4_legit_high_rate_below_threshold(opa):
    lab = B(opa)
    s = user_on_laptop(lab, "alice", acr="silver")
    for _ in range(20):
        lab.clock.tick(0.5)
        v = lab.request(s, "internal", device=LAPTOP["alice"])
    assert ok(v)


def test_b5_new_enrolled_device(opa):
    lab = B(opa)
    lab.heartbeat("dev-alice-new")
    s = lab.login("alice", acr="silver")
    assert ok(lab.request(s, "internal", device="dev-alice-new"))


def test_b6_long_working_session(opa):
    lab = B(opa)
    s = user_on_laptop(lab, "alice", acr="silver")
    for _ in range(9 * 12):                                 # 9 h, a request every 5 min
        lab.clock.tick(300)
        lab.heartbeat(LAPTOP["alice"])
        v = lab.request(s, "internal", device=LAPTOP["alice"])
    assert ok(v)


def test_step_up_satisfies_sensitive(opa):
    lab = B(opa)
    s = user_on_laptop(lab, "bob", acr="silver")
    v = lab.request(s, "sensitive", device=LAPTOP["bob"])
    assert v.decision == "STEP_UP" and "loa:below_resource_minimum" in v.reasons
    s.acr, s.auth_time = "gold", lab.clock()                # user completes TOTP
    assert ok(lab.request(s, "sensitive", device=LAPTOP["bob"]))
