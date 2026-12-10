"""ADR-4: the decision service fails closed.

- The PDP (OPA) raising or timing out yields DENY, never ALLOW.
- A revoke that cannot reach the Session Controller is still enforced: ADS writes
  the deny-list entry itself, so the gateway blocks the session's next request.
"""
import sys
from pathlib import Path

import fakeredis

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.pipeline import Deps, decide  # noqa: E402
from app.resources import Resource  # noqa: E402
from twcommon import keys  # noqa: E402

NOW = 1_800_000_000.0
INTERNAL = Resource("internal", "/api/internal", 1)
CLAIMS = {"sub": "u-alice", "preferred_username": "alice", "sid": "sid-1", "acr": "silver",
          "auth_time": NOW - 60, "realm_access": {"roles": ["employee"]}}


class PolicyDown:
    def decide(self, opa_input):
        raise TimeoutError("opa did not answer")


class PolicyRevokes:
    def decide(self, opa_input):
        return {"decision": "REVOKE", "allow": False, "session_action": "revoke",
                "reasons": ["risk:revoke_band"]}


class ControllerDown:
    def act(self, action, sid, reason):
        raise ConnectionError("session-controller unreachable")


class FixedRisk:
    def evaluate(self, sid, device):
        return {"score": 90.0, "ts": NOW, "signals": {}}


def _decide(d):
    return decide(d, claims=CLAIMS, token_error=None, res=INTERNAL, method="GET", path="/api/internal/docs",
                  ip="10.0.0.5", ua="test", device_id=None, device_proof=None)


def test_pdp_error_denies_in_mode_a():
    v = _decide(Deps(mode="A", strategy="S5", redis=None, risk=None, policy=PolicyDown(), controller=None,
                     clock=lambda: NOW))
    assert v.decision == "DENY" and v.status == 403
    assert v.reasons == ["pdp:unavailable:TimeoutError"]


def test_pdp_error_denies_in_mode_b():
    r = fakeredis.FakeRedis(decode_responses=True)
    v = _decide(Deps(mode="B", strategy="S1", redis=r, risk=FixedRisk(), policy=PolicyDown(), controller=None,
                     clock=lambda: NOW))
    assert v.decision == "DENY" and v.status == 403
    assert v.reasons == ["pdp:unavailable:TimeoutError"]


def test_revoke_is_enforced_when_controller_is_down():
    r = fakeredis.FakeRedis(decode_responses=True)
    d = Deps(mode="B", strategy="S1", redis=r, risk=FixedRisk(), policy=PolicyRevokes(),
             controller=ControllerDown(), clock=lambda: NOW)
    v = _decide(d)
    assert v.decision == "REVOKE" and v.status == 401
    assert v.audit["enforced"] == "error:ConnectionError"
    assert r.exists(keys.revoked("sid-1"))
    # the next request of the same session is stopped at the deny-list, before the PDP
    nxt = _decide(d)
    assert nxt.decision == "REVOKE" and nxt.reasons == ["session:revoked"]
    assert nxt.audit["fast_path"] == "denylist"
