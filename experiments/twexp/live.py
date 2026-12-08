"""Live scenario runner: the same YAML scenarios, through the real stack.

Runs inside the `tester` container (one IP per client zone, no access to the
internal network). Real Keycloak logins (LoA1/LoA2, step-up keeps the sid),
real signed heartbeats to device-service, real requests through the Nginx PEP
from the zone's source IP. What the client cannot see (risk updates, proactive
PA actions) is joined afterwards from the audit database by live_join.py.

    docker compose run --rm tester python -m twexp.live --mode B --seeds 3 --fast
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from dataclasses import dataclass
from pathlib import Path

import httpx
import jwt

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "experiments"))

from twexp.scenario import Scenario, instantiate, load_all  # noqa: E402
from twlib import USERS, LoginError, failed_login, login  # noqa: E402
from twlib.device import Device  # noqa: E402
from twlib.net import ZoneClient  # noqa: E402

PATHS = {"public": "/api/public/info", "internal": "/api/internal/docs",
         "sensitive": "/api/sensitive/payroll", "admin": "/api/admin/users"}
UA_BROWSER = "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0"


@dataclass
class LiveSession:
    user: str
    actor: str
    mfa: bool
    token: str | None
    sid: str | None
    kc: httpx.Client                 # keeps the Keycloak SSO cookie for step-up


class LiveRunner:
    def __init__(self, mode: str, scenario: Scenario, seed: int, fast: bool):
        self.mode, self.sc, self.seed = mode, scenario, seed
        self.params, self.steps = instantiate(scenario, seed, fast)
        self.sessions: dict[str, LiveSession] = {}
        self.devices: dict[str, Device] = {}
        self.zone_clients: dict[tuple, ZoneClient] = {}
        self.res = {"scenario": scenario.id, "label": scenario.label, "mode": mode,
                    "strategy": os.getenv("TW_REEVAL", "S5") if mode in ("B", "B+") else "-", "seed": seed,
                    "params": self.params, "t_start": time.time(), "t_attack": None, "attack_sid": None,
                    "records": [], "actions": [], "flags": [], "logins": [], "evaluations": 0,
                    "sids": [], "error": None, "level": "live"}

    # -------------------------------------------------------------- helpers
    def device(self, dev_id: str) -> Device:
        if dev_id not in self.devices:
            self.devices[dev_id] = Device.enrolled(dev_id)
        return self.devices[dev_id]

    def client(self, zone: str, ua: str) -> ZoneClient:
        k = (zone, ua)
        if k not in self.zone_clients:
            self.zone_clients[k] = ZoneClient(zone, user_agent=ua)
        return self.zone_clients[k]

    def close(self):
        for d in self.devices.values():
            d.stop_agent()
        for c in self.zone_clients.values():
            c.close()
        for s in self.sessions.values():
            s.kc.close()

    def run(self) -> dict:
        try:
            self._steps(self.steps)
            time.sleep(3)                          # let the PA / collector catch up
        except Exception as e:
            self.res["error"] = f"{type(e).__name__}: {e}"
        finally:
            self.close()
        self.res["t_end"] = time.time()
        return self.res

    def _steps(self, steps):
        for st in steps:
            (op, arg), = st.items()
            getattr(self, f"_op_{op}")(arg if arg is not None else {})

    # -------------------------------------------------------------- steps
    def _op_tick(self, s):
        time.sleep(float(s))

    def _op_repeat(self, a):
        for _ in range(int(a["times"])):
            self._steps(a["steps"])

    def _op_agent(self, a):
        d = self.device(a["device"])
        if "every" in a:
            d.interval_s = float(a["every"])
        if a.get("compliant") is False:
            d.degrade(firewall=False)
        elif a.get("compliant") is True:
            d.degrade(firewall=True)
        d.heartbeat_once()
        d.start_agent()

    def _op_agent_stop(self, a):
        self.device(a["device"]).stop_agent()

    def _op_heartbeat(self, a):
        d = self.device(a["device"])
        if a.get("compliant") is False:
            d.degrade(firewall=False)
        d.heartbeat_once()

    def _op_login_failures(self, a):
        for _ in range(int(a.get("n", 1))):
            failed_login(USERS[a["user"]], 1)
            time.sleep(float(a.get("every", 1)))

    def _op_login(self, a):
        acr = a.get("acr", "auto")
        if acr == "auto":
            acr = "gold" if self.mode in ("A", "B+") else "silver"     # B+ = B policy, MFA at login
        actor = a.get("actor", "user")
        mfa = bool(a.get("mfa", actor != "attacker"))
        kc = httpx.Client(timeout=10.0, headers={"User-Agent": UA_BROWSER})
        if acr == "gold" and not mfa:                  # attacker knows the password only
            self.sessions[a["as"]] = LiveSession(a["user"], actor, mfa, None, None, kc)
            self._record(None, actor, "login", "-", "LOGIN_BLOCKED", 401, ["authn:mfa_failed"], None,
                         bool(a.get("objective", actor == "attacker")))
            return
        t = login(USERS[a["user"]], acr=acr, client=kc)
        sid = jwt.decode(t.access_token, options={"verify_signature": False}).get("sid")
        self.sessions[a["as"]] = LiveSession(a["user"], actor, mfa, t.access_token, sid, kc)
        self.res["logins"].append({"t": time.time(), "actor": actor, "acr": acr, "otp_asked": t.otp_asked})
        self.res["sids"].append(sid)

    def _op_step_up(self, a):
        s = self.sessions[a["session"]]
        t = login(USERS[s.user], acr="gold", max_age=0, client=s.kc)
        s.token = t.access_token

    def _op_attack_start(self, a):
        self.res["t_attack"] = time.time()
        s = self.sessions.get(a.get("session", ""))
        self.res["attack_sid"] = s.sid if s else None

    def _op_request(self, a):
        n, every = int(a.get("repeat", 1)), float(a.get("every", 0))
        for i in range(n):
            if i and every:
                time.sleep(every)
            self._one(a)

    def _send(self, s: LiveSession, a: dict) -> httpx.Response:
        zone, ua = a.get("zone", "TRUSTED"), a.get("ua", UA_BROWSER)
        if ua.startswith("Firefox/"):               # scenario shorthand -> full browser UA
            ua = f"Mozilla/5.0 (X11; Linux x86_64) {ua}.0"
        zc = self.client(zone, ua)
        zc.token = s.token
        if a.get("device"):
            zc.device = self.device(a["device"])
        elif a.get("forge_device"):
            zc.device = Device.rogue(a["forge_device"])        # claims the id, cannot sign
        else:
            zc.device = None
        return zc.get(PATHS[a["resource"]])

    def _one(self, a):
        s = self.sessions[a["session"]]
        actor = a.get("actor", s.actor)
        objective = bool(a.get("objective", False))
        zone = a.get("zone", "TRUSTED")
        if s.token is None:
            self._record(None, actor, a["resource"], zone, "LOGIN_BLOCKED", 401, ["authn:no_session"], None,
                         objective)
            return
        r = self._send(s, a)
        self._record_resp(s, actor, a, r, objective)
        dec = r.headers.get("x-tw-decision", "")
        if dec == "STEP_UP" and actor == s.actor and s.mfa:
            try:
                self._op_step_up({"session": a["session"]})
            except LoginError as e:
                self.res["error"] = f"step-up failed: {e}"
                return
            r = self._send(s, a)
            self._record_resp(s, actor, a, r, objective, retry=True)

    def _record_resp(self, s, actor, a, r: httpx.Response, objective, retry=False):
        reasons = [x for x in (r.headers.get("x-tw-reasons") or "").split(",") if x]
        self._record(s.sid, actor, a["resource"], a.get("zone", "TRUSTED"),
                     r.headers.get("x-tw-decision") or ("ALLOW" if r.status_code == 200 else "?"),
                     r.status_code, reasons, None, objective, retry, r.headers.get("x-tw-request-id"))

    def _record(self, sid, actor, resource, zone, decision, status, reasons, risk, objective, retry=False,
                request_id=None):
        self.res["records"].append({"t": time.time(), "sid": sid, "actor": actor, "resource": resource,
                                    "zone": zone, "decision": decision, "status": status, "reasons": reasons,
                                    "risk": risk, "r_eff": None, "objective": objective, "retry": retry,
                                    "request_id": request_id})


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", required=True, choices=["A", "B", "B+"],
                    help="must match the stack's TW_MODE (B+ runs on a mode-B stack, MFA at every login)")
    ap.add_argument("--seeds", type=int, default=3)
    ap.add_argument("--first-seed", type=int, default=0)
    ap.add_argument("--only", nargs="*")
    ap.add_argument("--skip", nargs="*", default=["B6"], help="scenarios too long for live runs")
    ap.add_argument("--fast", action="store_true", help="lower bound of durations/counts")
    ap.add_argument("--out", default=None)
    a = ap.parse_args(argv)
    scs = [s for s in load_all(only=a.only) if s.id not in set(a.skip or [])]
    out = Path(a.out or ROOT / "experiments" / "runs" / f"{time.strftime('%Y%m%d-%H%M%S')}-live-{a.mode}")
    out.mkdir(parents=True, exist_ok=True)
    with (out / "runs.jsonl").open("a", encoding="utf-8") as f:
        for seed in range(a.first_seed, a.first_seed + a.seeds):
            for sc in scs:
                t0 = time.time()
                res = LiveRunner(a.mode, sc, seed, a.fast).run()
                f.write(json.dumps(res, default=str) + "\n")
                f.flush()
                print(f"{sc.id:4} mode {a.mode} seed {seed}: {len(res['records'])} requests, "
                      f"{time.time() - t0:.0f}s{'  ERROR ' + res['error'] if res['error'] else ''}", flush=True)
    print(f"runs: {out / 'runs.jsonl'}")


if __name__ == "__main__":
    main()
