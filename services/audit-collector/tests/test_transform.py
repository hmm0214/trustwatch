import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import transform as T  # noqa: E402

ADS = {"ts": "2026-12-07T02:51:43.123+00:00", "epoch": 1796611903.123, "component": "ads", "event": "decision",
       "request_id": "r1", "ip": "10.10.0.100", "method": "GET", "path": "/api/internal/docs",
       "resource": "internal", "sensitivity": 1, "user_agent": "x", "decision": "STEP_UP",
       "reasons": ["risk:step_up_band"], "http_status": 401, "mode": "B", "strategy": "S5", "user": "bob",
       "sid": "s1", "roles": ["employee"], "risk_score": 55.0, "r_eff": 65, "risk_source": "evaluated",
       "pip_events": ["ip_changed"], "total_ms": 4.2, "opa_ms": 1.1, "risk_ms": 2.0}


def test_decision_row_columns_and_types():
    row = T.decision_row(ADS)
    assert len(row) == len(T.DECISION_COLS)
    d = dict(zip(T.DECISION_COLS, row, strict=True))
    assert d["ts"].timestamp() == ADS["epoch"]
    assert d["reasons"] == ["risk:step_up_band"] and d["pip_events"] == ["ip_changed"]
    assert d["username"] == "bob" and d["risk_score"] == 55.0 and d["http_status"] == 401
    assert json.loads(d["raw"])["request_id"] == "r1"


def test_decision_row_mode_a_minimal():
    d = dict(zip(T.DECISION_COLS, T.decision_row({"ts": "2026-12-07T02:51:43+00:00", "decision": "DENY",
                                                  "reasons": ["authn:required"], "ip": "-"}), strict=True))
    assert d["ip"] is None and d["risk_score"] is None and d["pip_events"] == []


def test_pep_row_handles_nginx_strings():
    d = dict(zip(T.PEP_COLS, T.pep_row({"ts": "2026-12-07T02:51:43+00:00", "status": "403", "decision": "",
                                        "request_time": "0.003", "authz_time": "", "ip": "172.16.0.100"}), strict=True))
    assert d["status"] == 403 and d["decision"] is None and d["request_time"] == 0.003 and d["authz_time"] is None


def test_stream_rows():
    r = T.risk_row("1-0", {"sid": "s1", "score": "72.0", "prev": "", "override": "", "ts": "1796611903.5",
                           "trigger": "event:concurrent_use"})
    assert r[1:] == ("s1", 72.0, None, None, "event:concurrent_use", "1-0")
    e = T.enforcement_row("2-0", {"sid": "s1", "action": "revoke", "ts": "1796611904",
                                  "detail": json.dumps({"reason": "risk=100", "source": "ads"})})
    assert e[2:5] == ("revoke", "risk=100", "ads")
    v = T.event_row("3-0", {"type": "heartbeat", "sid": "", "ts": "1796611905", "detail": "{}"})
    assert v[1:3] == ("heartbeat", None)


def test_trigger_kind_bounded():
    assert T.trigger_kind("event:ip_changed") == "event"
    assert T.trigger_kind("periodic:S2") == "periodic"
    assert T.trigger_kind(None) == "unknown"


def test_complete_lines_keeps_partial_tail():
    lines, used = T.complete_lines(b'{"a":1}\n{"b":2}\n{"c":')
    assert lines == [b'{"a":1}', b'{"b":2}'] and used == 16
    assert T.complete_lines(b'{"c":') == ([], 0)
