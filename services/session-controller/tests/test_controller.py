import sys
from pathlib import Path

import fakeredis
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.controller import (ControllerConfig, handle_pip_event, handle_risk_update,  # noqa: E402
                            restrict, revoke)
from twcommon import keys  # noqa: E402

CFG = ControllerConfig()
T0 = 1_800_000_000.0


class FakeIdP:
    def __init__(self, fail=False):
        self.deleted, self.fail = [], fail

    def delete_session(self, sid):
        if self.fail:
            raise ConnectionError("kc down")
        self.deleted.append(sid)
        return True


class Bands:
    """Mirror of trustwatch.session (default thresholds) for unit tests."""
    def action(self, risk):
        if risk.get("override") or risk["score"] >= 85:
            return "revoke"
        return "restrict" if risk["score"] >= 70 else "none"


@pytest.fixture
def r():
    r = fakeredis.FakeRedis(decode_responses=True)
    r.hset(keys.sess("s1"), mapping={"user": "alice", "status": "active", "acr": "silver"})
    r.zadd(keys.ACTIVE_SESSIONS, {"s1": T0})
    return r


def test_revoke_denylists_and_logs_out_once(r):
    idp = FakeIdP()
    out = revoke(r, idp, "s1", T0, reason="r", source="ads", cfg=CFG)
    assert out["idp_logout"] is True and idp.deleted == ["s1"]
    assert r.exists(keys.revoked("s1")) and r.ttl(keys.revoked("s1")) > 0
    assert r.hget(keys.sess("s1"), "status") == "revoked"
    assert revoke(r, idp, "s1", T0 + 1, reason="r", source="ads", cfg=CFG)["already"]
    assert idp.deleted == ["s1"]
    assert len(r.xrange(keys.ENFORCEMENT)) == 1


def test_revoke_survives_idp_failure(r):
    out = revoke(r, FakeIdP(fail=True), "s1", T0, reason="r", source="ads", cfg=CFG)
    assert out["idp_logout"].startswith("error") and r.exists(keys.revoked("s1"))


def test_restrict_then_step_up_clears(r):
    restrict(r, "s1", T0, reason="r", source="x", cfg=CFG)
    assert r.get(keys.restricted("s1")) == "0"      # public only until step-up
    r.hset(keys.sess("s1"), "acr", "gold")
    assert handle_pip_event(r, {"type": "acr_changed", "sid": "s1"}, T0 + 5)["action"] == "unrestrict"
    assert not r.exists(keys.restricted("s1"))


def test_restrict_skipped_when_revoked(r):
    revoke(r, None, "s1", T0, reason="r", source="x", cfg=CFG)
    assert restrict(r, "s1", T0, reason="r", source="x", cfg=CFG)["skipped"] == "revoked"


@pytest.mark.parametrize("score,override,expected", [
    (20, "", None), (72, "", "restrict"), (90, "", "revoke"), (10, "token_replay_confirmed", "revoke")])
def test_proactive_enforcement(r, score, override, expected):
    out = handle_risk_update(r, FakeIdP(), Bands(),
                             {"sid": "s1", "score": score, "override": override, "trigger": "event:x"}, T0, CFG)
    assert (out["action"] if out else None) == expected
    if out:
        assert out["source"] == "proactive:event:x"
