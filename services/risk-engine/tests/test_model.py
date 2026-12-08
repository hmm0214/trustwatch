"""Unit tests for the risk model. Scenario names follow docs/threat-model.md."""
import sys
from dataclasses import replace
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.model import RiskConfig, Signals, score  # noqa: E402

CFG = RiskConfig()
BASE = Signals(loa=2)          # MFA'd user on managed, compliant device in TRUSTED zone


def band(r: float, sensitivity: int = 0) -> str:
    """Reference of the default OPA bands (30/50/70/85) with R_eff = R + 10*S."""
    eff = min(100.0, r + 10 * sensitivity)
    for limit, name in ((30, "ALLOW"), (50, "MONITOR"), (70, "STEP_UP"), (85, "RESTRICT")):
        if eff < limit:
            return name
    return "REVOKE"


def test_clean_session_is_zero():
    r = score(BASE, CFG)
    assert r.score == 0 and r.contributions == [] and r.override is None


def test_groups_are_capped_at_100():
    s = replace(BASE, device_managed=False, device_compliant=False, heartbeat="MISSING", device_mismatch=True)
    assert score(s, CFG).groups["device"] == 100


def test_every_point_is_explained():
    s = replace(BASE, zone="UNTRUSTED", ua_changed=True)
    r = score(s, CFG)
    assert {c.rule for c in r.contributions} == {"N.zone_untrusted", "S.ua_changed"}
    assert "N.zone_untrusted" in r.explain()


@pytest.mark.parametrize("agg,expected_band", [("weighted", "MONITOR"), ("weighted_max", "STEP_UP")])
def test_stolen_session_depends_on_aggregation(agg, expected_band):
    """A2: same sid, other device + other network. Plain weighted sum dilutes
    strong single-group evidence; weighted_max keeps it (RQ2 comparison)."""
    s = replace(BASE, device_mismatch=True, ip_changed=True, zone="UNTRUSTED",
                zone_downgraded=True, ua_changed=True)
    r = score(s, replace(CFG, aggregation=agg))
    assert band(r.score, sensitivity=1) == expected_band   # attacker reads /internal


def test_token_replay_overrides_to_100():
    s = replace(BASE, concurrent_contexts=2, concurrent_ips=2)
    r = score(s, CFG, prev=5.0)
    assert r.score == 100 and r.override == "token_replay_confirmed"
    assert band(r.score) == "REVOKE"


def test_override_can_be_disabled_for_ablation():
    s = replace(BASE, concurrent_contexts=2, concurrent_ips=2)
    assert score(s, replace(CFG, overrides_enabled=False)).override is None


def test_disabled_group_fires_no_points_for_ablation():
    s = replace(BASE, device_mismatch=True, zone="UNTRUSTED")
    r = score(s, replace(CFG, disabled_groups=["device"]))
    assert r.groups["device"] == 0 and {c.rule for c in r.contributions} == {"N.zone_untrusted"}
    assert score(s, CFG).score > r.score


def test_revoked_sid_is_always_100():
    assert score(replace(BASE, sid_revoked=True), CFG).score == 100


def test_symmetric_smoothing_delays_rise():
    s = replace(BASE, device_compliant=False, heartbeat="MISSING")  # D=85 -> raw 68 with weighted_max
    first = score(s, replace(CFG, smoothing="symmetric"), prev=0.0)
    assert first.score == pytest.approx(0.6 * first.raw)
    assert first.score < first.raw


def test_asymmetric_smoothing_rises_fast_decays_slow():
    cfg = replace(CFG, smoothing="asymmetric", alpha=0.4)
    up = score(replace(BASE, heartbeat="MISSING"), cfg, prev=0.0)
    assert up.score == up.raw
    down = score(BASE, cfg, prev=up.score)
    assert 0 < down.score < up.score


def test_missing_heartbeat_alone_never_revokes():
    """E4 rule: absent telemetry is not proof of attack."""
    r = score(replace(BASE, heartbeat="MISSING"), CFG)
    assert band(r.score, sensitivity=3) != "REVOKE"


def test_short_heartbeat_gap_on_public_is_allowed():
    """B3 benign: brief STALE heartbeat should not interrupt low-sensitivity work."""
    r = score(replace(BASE, heartbeat="STALE"), CFG)
    assert band(r.score, sensitivity=1) in ("ALLOW", "MONITOR")


def test_legit_network_change_is_not_blocked():
    """B1 benign: same device moves TRUSTED -> REMOTE."""
    s = replace(BASE, zone="REMOTE", ip_changed=True, zone_downgraded=True)
    assert band(score(s, CFG).score, sensitivity=1) in ("ALLOW", "MONITOR")


def test_brute_force_then_success_requires_step_up_for_sensitive():
    """A1: many failures before the valid login."""
    r = score(replace(BASE, loa=1, failed_logins_10m=6), CFG)
    assert band(r.score, sensitivity=2) in ("STEP_UP", "RESTRICT", "REVOKE")


def test_sensitivity_changes_decision_for_same_session():
    r = score(replace(BASE, zone="UNTRUSTED"), CFG)
    assert band(r.score, 0) != band(r.score, 3)
