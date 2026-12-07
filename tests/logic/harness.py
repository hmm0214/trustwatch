"""In-process TrustWatch harness: real ADS pipeline + real risk engine + real OPA
(policy server started from deploy/opa/bundle) + session controller logic, on
fakeredis with a controllable clock. No Docker needed.

Used for fast scenario tests now, and for the offline replay sweeps of E3
later (decisions are deterministic given the event trace and the config).
"""
from __future__ import annotations

import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

import fakeredis
import httpx

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "libs" / "twcommon"))

from twcommon import keys  # noqa: E402
from twcommon.device_proof import sign  # noqa: E402
from twcommon.telemetry import TelemetryConfig, record_heartbeat, record_login_failure  # noqa: E402


def _load_pkg(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path / "__init__.py",
                                                  submodule_search_locations=[str(path)])
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


_load_pkg("ads_app", ROOT / "services" / "ads" / "app")
_load_pkg("risk_app", ROOT / "services" / "risk-engine" / "app")
_load_pkg("sc_app", ROOT / "services" / "session-controller" / "app")
from ads_app.pipeline import Deps, decide  # noqa: E402
from ads_app.resources import load_resources, match_resource  # noqa: E402
from risk_app.service import evaluate_session, load_risk_config, sids_for_event, sweep  # noqa: E402
from sc_app.controller import ControllerConfig, handle_risk_update, restrict, revoke  # noqa: E402

DEVICES = json.loads((ROOT / "deploy" / "devices.json").read_text(encoding="utf-8"))
RESOURCES = load_resources(ROOT / "deploy" / "opa" / "bundle" / "trustwatch" / "data.json")
PATHS = {"public": "/api/public/info", "internal": "/api/internal/docs",
         "sensitive": "/api/sensitive/payroll", "admin": "/api/admin/users"}
ZONE_IP = {"TRUSTED": "10.10.0.21", "REMOTE": "172.16.0.21", "UNTRUSTED": "192.168.50.66"}
ROLES = {"alice": ["employee"], "bob": ["employee", "manager"], "carol": ["employee", "admin"]}


def find_opa() -> str:
    exe = os.getenv("TW_OPA_BIN") or shutil.which("opa")
    if not exe:
        raise RuntimeError("set TW_OPA_BIN to an OPA binary")
    return os.path.abspath(exe)      # Popen runs with cwd=ROOT; a relative exe path would not resolve


class OpaServer:
    def __init__(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        self.port = s.getsockname()[1]
        s.close()
        # relative path on purpose: OPA reads "C:\..." as "<prefix>:<path>" and mounts data wrongly
        self.proc = subprocess.Popen([find_opa(), "run", "--server", f"--addr=127.0.0.1:{self.port}",
                                      "deploy/opa/bundle"], cwd=ROOT,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.c = httpx.Client(base_url=f"http://127.0.0.1:{self.port}", timeout=5.0)
        for _ in range(100):
            try:
                if self.c.get("/health").status_code == 200:
                    return
            except httpx.HTTPError:
                time.sleep(0.05)
        raise RuntimeError("OPA did not start")

    def decide(self, opa_input: dict) -> dict:
        body = self.c.post("/v1/data/trustwatch/authz/result", json={"input": opa_input}).json()
        if "result" not in body:
            raise RuntimeError(f"policy undefined for input: {opa_input}")
        return body["result"]

    def session_action(self, risk: dict) -> str:
        return self.c.post("/v1/data/trustwatch/session/result", json={"input": {"risk": risk}}).json()["result"]["action"]

    def put_policy_data(self, path: str, value) -> None:
        self.c.put(f"/v1/data/trustwatch/policy/{path}", json=value).raise_for_status()

    def stop(self):
        self.proc.terminate()
        self.proc.wait(timeout=5)


class Clock:
    def __init__(self, t: float = 1_800_000_000.0):
        self.t = t

    def __call__(self) -> float:
        return self.t

    def tick(self, s: float) -> float:
        self.t += s
        return self.t


@dataclass
class Session:
    user: str
    sid: str
    acr: str = "gold"
    auth_time: float = 0.0

    def claims(self) -> dict:
        return {"sub": f"sub-{self.user}", "preferred_username": self.user, "sid": self.sid, "acr": self.acr,
                "auth_time": self.auth_time, "realm_access": {"roles": ROLES[self.user]}}


@dataclass
class Lab:
    opa: OpaServer
    mode: str = "B"
    strategy: str = "S5"
    clock: Clock = field(default_factory=Clock)
    r: fakeredis.FakeRedis = field(default_factory=lambda: fakeredis.FakeRedis(decode_responses=True))
    tcfg: TelemetryConfig = field(default_factory=TelemetryConfig)
    sc_cfg: ControllerConfig = field(default_factory=ControllerConfig)
    log: list = field(default_factory=list)
    _n: int = 0
    _last_event: str | None = None

    def __post_init__(self):
        for dev_id, d in DEVICES["devices"].items():
            self.r.hset(keys.device_enroll(dev_id), mapping={"owner": d["owner"], "managed": int(d["managed"]),
                                                             "secret": d["secret"]})
        lab = self

        class Risk:
            def evaluate(self, sid, device):
                return evaluate_session(lab.r, sid, lab.clock(), rcfg=load_risk_config(lab.r), tcfg=lab.tcfg,
                                        trigger="request", request_device=device)

        class Controller:
            def act(self, action, sid, reason):
                fn = revoke if action == "revoke" else restrict
                kw = {"cfg": lab.sc_cfg, "reason": reason, "source": "ads"}
                fn(lab.r, None, sid, lab.clock(), **kw) if action == "revoke" else fn(lab.r, sid, lab.clock(), **kw)

        self.deps = Deps(mode=self.mode, strategy=self.strategy, redis=self.r, risk=Risk(), policy=self.opa,
                         controller=Controller(), tcfg=self.tcfg, clock=self.clock)

    # ---- actors ---------------------------------------------------------------
    def login(self, user: str, acr: str = "gold") -> Session:
        self._n += 1
        return Session(user, f"sid-{self._n}", acr, self.clock())

    def heartbeat(self, device_id: str, compliant: bool = True) -> None:
        record_heartbeat(self.r, device_id, managed=bool(DEVICES["devices"][device_id]["managed"]),
                         compliant=compliant, posture={}, now=self.clock())

    def login_failure(self, user: str, n: int = 1) -> None:
        for _ in range(n):
            record_login_failure(self.r, user, self.clock())

    def process_events(self) -> None:
        """Emulates the risk-engine event consumer (S4/S5) for background events
        (heartbeats, login failures) that happened since the last call."""
        if self.strategy not in ("S4", "S5"):
            return
        for eid, ev in self.r.xrange(keys.EVENTS, min=f"({self._last_event}" if self._last_event else "-"):
            self._last_event = eid
            for sid in sids_for_event(self.r, ev):
                if ev.get("sid"):
                    continue          # request-time events are evaluated inline by the ADS
                evaluate_session(self.r, sid, self.clock(), rcfg=load_risk_config(self.r), tcfg=self.tcfg,
                                 trigger=f"event:{ev['type']}")

    def request(self, sess: Session | None, resource: str, *, zone: str = "TRUSTED",
                device: str | None = None, forge_device: str | None = None, ua: str = "Firefox/133"):
        self.process_events()
        path = PATHS[resource]
        proof = None
        dev_hdr = device or forge_device
        if device:
            proof = sign(DEVICES["devices"][device]["secret"], "GET", path, int(self.clock()))
        v = decide(self.deps, claims=sess.claims() if sess else None, token_error=None,
                   res=match_resource(RESOURCES, path), method="GET", path=path, ip=ZONE_IP[zone], ua=ua,
                   device_id=dev_hdr, device_proof=proof)
        self.log.append({"t": self.clock(), "sid": sess.sid if sess else None, "resource": resource,
                         "zone": zone, "decision": v.decision, "status": v.status, "reasons": v.reasons,
                         "risk": v.audit.get("risk_score")})
        return v

    # ---- background re-evaluation (event/periodic paths) ---------------------
    def background(self) -> list:
        """Run one periodic sweep and let the PA act on every risk update."""
        sweep(self.r, self.clock(), rcfg=load_risk_config(self.r), tcfg=self.tcfg, trigger="periodic")
        acted = []

        class P:
            def action(_, risk):
                return self.opa.session_action(risk)

        for _, msg in self.r.xrange(keys.RISK_UPDATES):
            out = handle_risk_update(self.r, None, P(), msg, self.clock(), self.sc_cfg)
            if out and not out.get("already"):
                acted.append(out)
        self.r.delete(keys.RISK_UPDATES)
        return acted
