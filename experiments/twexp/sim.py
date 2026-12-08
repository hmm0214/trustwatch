"""Logic-level scenario executor (offline, deterministic).

Runs one instantiated scenario on the in-process harness (tests/logic/harness.py):
real ADS pipeline + real risk engine + real OPA + Session Controller logic, on
fakeredis with a simulated clock. Background behaviour of the live system is
emulated second by second while the clock advances:

  device agents      heartbeat every `every` s (default 5)
  risk-engine S2/S3  periodic sweep every 5 s / 30 s
  risk-engine S4/S5  event consumer (tw:events); S5 also heartbeat sweep every 5 s
  session-controller consumes tw:risk-updates and REVOKEs/RESTRICTs proactively
                     (all mode-B strategies)

Step vocabulary
---------------
login:          {as, user, acr: auto|gold|silver, actor: user|attacker, mfa: bool}
                acr auto = gold in mode A (always MFA), silver in mode B (ADR-1),
                gold in mode B+ (mode B policy, but MFA at every login like A).
                An attacker without the second factor cannot complete a gold login.
step_up:        {session}                       user completes TOTP now
agent:          {device, every: 5, compliant: true}   start/modify device agent
agent_stop:     {device}
heartbeat:      {device, compliant: true}       one-off heartbeat
login_failures: {user, n, every: 1}
tick:           seconds
attack_start:   {session}                       t0 for MTTD/MTTE; marks the attacked session
request:        {session, resource, zone, device, forge_device, ua,
                 actor: user|attacker|probe, objective: bool, repeat: 1, every: 0}
                A benign user who gets STEP_UP completes MFA (if able) and retries once.
repeat:         {times, steps: [...]}
"""
from __future__ import annotations

import math
import sys
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "logic"))

from harness import Lab, OpaServer  # noqa: E402,F401  (re-exported for runners)
from risk_app.service import heartbeat_sweep, load_risk_config, sweep  # noqa: E402
from sc_app.controller import handle_pip_event, handle_risk_update  # noqa: E402
from twcommon import keys  # noqa: E402
from twcommon.telemetry import TelemetryConfig  # noqa: E402

from .scenario import Scenario, instantiate  # noqa: E402

PERIODIC = {"S2": 5.0, "S3": 30.0}
HB_SWEEP = {"S5": 5.0}
BLOCKING = {"DENY", "STEP_UP", "RESTRICT", "REVOKE", "LOGIN_BLOCKED"}


@dataclass
class SimSession:
    name: str
    sess: object | None              # harness Session, None when login was blocked
    actor: str
    mfa: bool


@dataclass
class RunResult:
    scenario: str
    label: str
    mode: str
    strategy: str
    seed: int
    params: dict
    t_start: float
    t_attack: float | None = None
    attack_sid: str | None = None
    t_end: float = 0.0
    records: list = field(default_factory=list)     # one per PEP decision
    actions: list = field(default_factory=list)     # proactive PA actions
    flags: list = field(default_factory=list)       # risk updates >= monitor band
    evaluations: int = 0                            # risk-engine evaluations (cost, RQ3)
    logins: list = field(default_factory=list)      # {t, actor, acr}: login-time MFA counts as friction
    risk_trace: list = field(default_factory=list)  # [t, sid, score] of every risk update (ROC, RQ2)
    error: str | None = None

    def to_dict(self) -> dict:
        return self.__dict__.copy()


class Runner:
    def __init__(self, opa: OpaServer, mode: str, strategy: str, thresholds: dict,
                 tcfg: TelemetryConfig | None = None):
        self.opa, self.mode, self.strategy = opa, mode, strategy
        self.policy_mode = "B" if mode == "B+" else mode       # B+ = B policy, MFA at login
        self.thr = thresholds
        self.lab = Lab(opa, mode=self.policy_mode, strategy=strategy, tcfg=tcfg or TelemetryConfig())
        self.sessions: dict[str, SimSession] = {}
        self.agents: dict[str, dict] = {}
        self.hb_states: dict[str, str] = {}
        self._ru_last = "0-0"
        self._ev_last = "0-0"

    # ---------------------------------------------------------------- time
    def tick(self, seconds: float) -> None:
        end = self.lab.clock() + float(seconds)
        while self.lab.clock() < end - 1e-9:
            now = self.lab.clock()
            nxt = min(end, math.floor(now) + 1.0)
            self.lab.clock.t = nxt
            if nxt == math.floor(nxt):
                self._on_second(int(nxt))

    def _on_second(self, t: int) -> None:
        for dev, a in self.agents.items():
            if a["running"] and (t - a["start"]) % a["every"] == 0:
                self.lab.heartbeat(dev, compliant=a["compliant"])
        if self.policy_mode != "B":
            return
        r, now = self.lab.r, self.lab.clock()
        rcfg = load_risk_config(r)
        if self.strategy in PERIODIC and t % int(PERIODIC[self.strategy]) == 0:
            sweep(r, now, rcfg=rcfg, tcfg=self.lab.tcfg, trigger=f"periodic:{self.strategy}")
        if self.strategy in ("S4", "S5"):
            self.lab.process_events()
        if self.strategy in HB_SWEEP and t % int(HB_SWEEP[self.strategy]) == 0:
            heartbeat_sweep(r, now, rcfg=rcfg, tcfg=self.lab.tcfg, last_states=self.hb_states)
        self._pa_drain()

    def _pa_drain(self) -> None:
        """Session Controller: consume risk updates, act on them, record flags."""
        r, opa = self.lab.r, self.opa

        class P:
            def action(_, risk):
                return opa.session_action(risk)

        for mid, msg in r.xrange(keys.RISK_UPDATES, min=f"({self._ru_last}"):
            self._ru_last = mid
            self.res.evaluations += 1
            score = float(msg["score"])
            self.res.risk_trace.append([float(msg["ts"]), msg["sid"], score])
            if score >= self.thr["monitor"] or msg.get("override"):
                self.res.flags.append({"t": float(msg["ts"]), "sid": msg["sid"], "score": score,
                                       "override": msg.get("override") or None, "trigger": msg.get("trigger")})
            out = handle_risk_update(r, None, P(), msg, self.lab.clock(), self.lab.sc_cfg)
            if out and not out.get("already") and not out.get("skipped"):
                self.res.actions.append({"t": self.lab.clock(), "sid": msg["sid"], "action": out.get("action"),
                                         "source": "pa"})
        for eid, ev in r.xrange(keys.EVENTS, min=f"({self._ev_last}"):   # step-up lifts RESTRICT
            self._ev_last = eid
            out = handle_pip_event(r, ev, self.lab.clock())
            if out:
                self.res.actions.append({"t": self.lab.clock(), "sid": ev.get("sid"), "action": "unrestrict",
                                         "source": "pa"})

    # ---------------------------------------------------------------- steps
    def run(self, sc: Scenario, seed: int, override: dict | None = None) -> RunResult:
        params, steps = instantiate(sc, seed, override=override)
        self.res = RunResult(sc.id, sc.label, self.mode, self.strategy if self.policy_mode == "B" else "-",
                             seed, params, t_start=self.lab.clock())
        try:
            self._steps(steps)
            self.tick(10)            # let background workers / PA finish
        except Exception as e:       # a broken scenario must not kill a sweep
            self.res.error = f"{type(e).__name__}: {e}"
        self.res.t_end = self.lab.clock()
        return self.res

    def _steps(self, steps: list) -> None:
        for st in steps:
            if not isinstance(st, dict) or len(st) != 1:
                raise ValueError(f"bad step: {st!r}")
            (op, arg), = st.items()
            getattr(self, f"_op_{op}")(arg if arg is not None else {})

    def _op_tick(self, s):
        self.tick(float(s))

    def _op_repeat(self, a):
        for _ in range(int(a["times"])):
            self._steps(a["steps"])

    def _op_agent(self, a):
        cur = self.agents.get(a["device"], {})
        self.agents[a["device"]] = {"every": int(a.get("every", cur.get("every", 5))),
                                    "compliant": bool(a.get("compliant", cur.get("compliant", True))),
                                    "running": True, "start": int(self.lab.clock())}
        self.lab.heartbeat(a["device"], compliant=self.agents[a["device"]]["compliant"])

    def _op_agent_stop(self, a):
        if a["device"] in self.agents:
            self.agents[a["device"]]["running"] = False

    def _op_heartbeat(self, a):
        self.lab.heartbeat(a["device"], compliant=bool(a.get("compliant", True)))

    def _op_login_failures(self, a):
        for _ in range(int(a.get("n", 1))):
            self.lab.login_failure(a["user"])
            self.tick(float(a.get("every", 1)))

    def _op_login(self, a):
        acr = a.get("acr", "auto")
        if acr == "auto":
            acr = "gold" if self.mode in ("A", "B+") else "silver"
        actor = a.get("actor", "user")
        mfa = bool(a.get("mfa", actor != "attacker"))
        if acr == "gold" and not mfa:
            self.sessions[a["as"]] = SimSession(a["as"], None, actor, mfa)
            self._record(None, actor, "login", "-", "LOGIN_BLOCKED", 401, ["authn:mfa_failed"], None,
                         objective=bool(a.get("objective", actor == "attacker")))
            return
        self.sessions[a["as"]] = SimSession(a["as"], self.lab.login(a["user"], acr=acr), actor, mfa)
        self.res.logins.append({"t": self.lab.clock(), "actor": actor, "acr": acr})

    def _op_step_up(self, a):
        s = self.sessions[a["session"]].sess
        s.acr, s.auth_time = "gold", self.lab.clock()

    def _op_attack_start(self, a):
        self.res.t_attack = self.lab.clock()
        ss = self.sessions.get(a.get("session", ""))
        self.res.attack_sid = ss.sess.sid if ss and ss.sess else None

    def _op_request(self, a):
        n, every = int(a.get("repeat", 1)), float(a.get("every", 0))
        for i in range(n):
            if i and every:
                self.tick(every)
            self._one_request(a)

    def _one_request(self, a):
        ss = self.sessions[a["session"]]
        actor = a.get("actor", ss.actor)
        objective = bool(a.get("objective", False))
        if ss.sess is None:
            self._record(None, actor, a["resource"], a.get("zone", "TRUSTED"), "LOGIN_BLOCKED", 401,
                         ["authn:no_session"], None, objective)
            return
        kw = {"zone": a.get("zone", "TRUSTED"), "ua": a.get("ua", "Firefox/133")}
        if a.get("device"):
            kw["device"] = a["device"]
        if a.get("forge_device"):
            kw["forge_device"] = a["forge_device"]
        v = self.lab.request(ss.sess, a["resource"], **kw)
        self._record(ss.sess.sid, actor, a["resource"], kw["zone"], v.decision, v.status, v.reasons,
                     v.audit.get("risk_score"), objective, r_eff=v.audit.get("r_eff"))
        # only whoever logged in (and holds the second factor) can answer a step-up;
        # a thief replaying someone else's token cannot
        if v.decision == "STEP_UP" and actor == ss.actor and ss.mfa:
            self._op_step_up({"session": a["session"]})
            self.tick(float(a.get("mfa_delay", 8)))           # time to type the TOTP
            v = self.lab.request(ss.sess, a["resource"], **kw)
            self._record(ss.sess.sid, actor, a["resource"], kw["zone"], v.decision, v.status, v.reasons,
                         v.audit.get("risk_score"), objective, retry=True, r_eff=v.audit.get("r_eff"))
        if v.audit.get("enforced") in ("revoke", "restrict"):
            self.res.actions.append({"t": self.lab.clock(), "sid": ss.sess.sid,
                                     "action": v.audit["enforced"], "source": "ads"})

    def _record(self, sid, actor, resource, zone, decision, status, reasons, risk, objective,
                retry=False, r_eff=None):
        self.res.records.append({"t": self.lab.clock(), "sid": sid, "actor": actor, "resource": resource,
                                 "zone": zone, "decision": decision, "status": status, "reasons": reasons,
                                 "risk": risk, "r_eff": r_eff, "objective": objective, "retry": retry})


def thresholds_from_opa(opa: OpaServer) -> dict:
    return opa.c.get("/v1/data/trustwatch/policy/thresholds").json()["result"]


def run_one(opa: OpaServer, sc: Scenario, *, mode: str, strategy: str = "S5", seed: int = 0,
            thresholds: dict | None = None, risk_overrides: dict | None = None,
            params_override: dict | None = None, telemetry_overrides: dict | None = None) -> RunResult:
    """telemetry_overrides: TelemetryConfig fields to change, e.g. {"heartbeat_missing_s": 30} (E4b)."""
    tcfg = TelemetryConfig(**telemetry_overrides) if telemetry_overrides else None
    rn = Runner(opa, mode, strategy, thresholds or thresholds_from_opa(opa), tcfg)
    if risk_overrides:
        import json
        rn.lab.r.set(keys.CONFIG_RISK, json.dumps(risk_overrides))
    return rn.run(sc, seed, params_override)
