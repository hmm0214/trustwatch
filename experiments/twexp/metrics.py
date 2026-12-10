"""Per-run outcomes and aggregated metrics (definitions fixed in docs/experiment-protocol.md).

Attack run (label = attack), t0 = attack_start:
  detected    first evidence after t0 that the system noticed the attacked session:
              risk update >= monitor band (or critical override), a non-ALLOW decision on
              that session for a risk/device/session reason, a proactive PA action, or a
              failed second factor at login.
  prevented   every attacker *objective* request was refused at the PEP (Prevention@PEP).
              Detection without prevention is reported separately: a REVOKE log line is
              not proof; only refused requests count.
  leaked      number of objective requests the PEP allowed.
  MTTD        t_detect - t0
  MTTE        t_enforce - t0, t_enforce = first refused objective request or first
              REVOKE/RESTRICT applied to the attacked session.

  peak_risk   highest R_t on the attacked session after t0 (any session if none is
              known): the score a detector would threshold (ROC/AUC, RQ2).

Benign run (label = benign):
  fp_session        any user request finally refused (after a completed step-up) or the
                    session was REVOKEd/RESTRICTed.
  false_alarm       risk >= monitor band at any time (noticed but not necessarily disruptive).
  step_ups          step-up MFA prompts shown to the legitimate user during the session.
  login_mfa         second-factor prompts at login (mode A always; mode B never, ADR-1).
                    MFA/100 sessions = step_ups + login_mfa: the fair friction comparison.
  risk_step_ups     prompts caused by risk ("risk:step_up_band"), i.e. not by the resource LoA rule.
  peak_risk         highest R_t of any session of the run.
"""
from __future__ import annotations

from collections import defaultdict
from statistics import median

from .stats import bootstrap_ci, fisher_exact, mean, mcnemar_exact, percentile, wilson

# reasons that are plain access control, not evidence of an ongoing attack
_NON_DETECTION = {"rbac:role_not_permitted", "authn:required", "loa:below_resource_minimum", "resource:unknown"}


def outcome(run: dict) -> dict:
    o = {k: run[k] for k in ("scenario", "label", "mode", "strategy", "seed")}
    o["error"] = run.get("error")
    o["evaluations"] = run.get("evaluations", 0)
    o["duration_s"] = round(run["t_end"] - run["t_start"], 3)
    recs = run["records"]
    trace = run.get("risk_trace") or []
    if run["label"] == "attack":
        t0 = run["t_attack"] if run["t_attack"] is not None else run["t_start"]
        sid = run.get("attack_sid")
        objectives = [r for r in recs if r["objective"]]
        leaked = sum(1 for r in objectives if r["status"] == 200)
        cand_detect, cand_enforce = [], []
        for f in run["flags"]:
            if f["t"] >= t0 and (sid is None or f["sid"] == sid):
                cand_detect.append(f["t"])
        for r in recs:
            if r["t"] < t0:
                continue
            same = sid is None or r["sid"] == sid or r["decision"] == "LOGIN_BLOCKED"
            if same and r["decision"] != "ALLOW" and (set(r["reasons"]) - _NON_DETECTION
                                                      or r["decision"] == "MONITOR"):
                cand_detect.append(r["t"])
            if r["objective"] and r["status"] != 200:
                cand_enforce.append(r["t"])
        for a in run["actions"]:
            if a["t"] >= t0 and (sid is None or a["sid"] == sid) and a["action"] in ("revoke", "restrict"):
                cand_detect.append(a["t"])
                cand_enforce.append(a["t"])
        t_det = min(cand_detect) if cand_detect else None
        t_enf = min(cand_enforce) if cand_enforce else None
        o.update({"objectives": len(objectives), "leaked": leaked,
                  "prevented": bool(objectives) and leaked == 0,
                  "detected": t_det is not None,
                  "mttd": None if t_det is None else round(t_det - t0, 3),
                  "mtte": None if t_enf is None else round(t_enf - t0, 3),
                  "revoked": any(a["action"] == "revoke" and a["sid"] == sid for a in run["actions"]),
                  "peak_risk": max((x[2] for x in trace if x[0] >= t0 and (sid is None or x[1] == sid)),
                                   default=0.0)})
    else:
        user = [r for r in recs if r["actor"] == "user"]
        # a request counts once, by its final attempt (retry after step-up if any)
        finals = {}
        for i, r in enumerate(user):
            if r["retry"]:
                finals[max(k for k in finals if k < i)] = r
            else:
                finals[i] = r
        refused = [r for r in finals.values() if r["status"] != 200]
        disrupted = any(a["action"] in ("revoke", "restrict") for a in run["actions"])
        o.update({"requests": len(finals), "refused": len(refused),
                  "fp_session": bool(refused) or disrupted,
                  "false_alarm": bool(run["flags"]),
                  "step_ups": sum(1 for r in user if r["decision"] == "STEP_UP" and not r["retry"]),
                  "login_mfa": sum(1 for x in run.get("logins", []) if x["actor"] == "user" and x["acr"] == "gold"),
                  "risk_step_ups": sum(1 for r in user if r["decision"] == "STEP_UP" and not r["retry"]
                                       and "risk:step_up_band" in r["reasons"]),
                  "fp_reasons": sorted({x for r in refused for x in r["reasons"]}),
                  "peak_risk": max((x[2] for x in trace), default=0.0)})
    return o


def _rate(k, n):
    p, lo, hi = wilson(k, n)
    return {"k": k, "n": n, "p": p, "lo": lo, "hi": hi}


def _times(xs):
    xs = [x for x in xs if x is not None]
    if not xs:
        return {"n": 0}
    m, lo, hi = bootstrap_ci(xs, median)
    return {"n": len(xs), "median": m, "lo": lo, "hi": hi, "mean": mean(xs), "p95": percentile(xs, 95)}


def aggregate(outcomes: list[dict], by=("scenario", "mode", "strategy")) -> list[dict]:
    groups = defaultdict(list)
    for o in outcomes:
        groups[tuple(o[k] for k in by)].append(o)
    rows = []
    for key, os_ in sorted(groups.items()):
        row = dict(zip(by, key, strict=True))
        row["runs"] = len(os_)
        row["errors"] = sum(1 for o in os_ if o.get("error"))
        dur = sum(o["duration_s"] for o in os_)
        row["evals_per_min"] = 60 * sum(o["evaluations"] for o in os_) / dur if dur else 0.0
        att = [o for o in os_ if o["label"] == "attack"]
        ben = [o for o in os_ if o["label"] == "benign"]
        if att:
            row["ADR"] = _rate(sum(o["detected"] for o in att), len(att))
            row["Prevention"] = _rate(sum(o["prevented"] for o in att), len(att))
            row["MTTD"] = _times([o["mttd"] for o in att])
            row["MTTE"] = _times([o["mtte"] for o in att])
            row["leaked_mean"] = mean([o["leaked"] for o in att])
        if ben:
            row["FPR"] = _rate(sum(o["fp_session"] for o in ben), len(ben))
            row["FalseAlarm"] = _rate(sum(o["false_alarm"] for o in ben), len(ben))
            row["StepUp_per100"] = 100 * mean([o["step_ups"] for o in ben])
            row["MFA_per100"] = 100 * mean([o["step_ups"] + o["login_mfa"] for o in ben])
            row["RiskStepUp_per100"] = 100 * mean([o["risk_step_ups"] for o in ben])
        rows.append(row)
    return rows


def compare_modes(outcomes: list[dict], field: str = "prevented", strategy_b: str = "S5",
                  x: str = "A", y: str = "B") -> dict:
    """Mode x vs mode y on the same (scenario, seed): exact McNemar (paired) + Fisher (unpaired).
    Modes B and B+ are filtered on strategy_b. Keys "A"/"B" hold the rates of x/y."""
    def pick(mode):
        return {(o["scenario"], o["seed"]): o[field] for o in outcomes
                if o["mode"] == mode and field in o and (mode == "A" or o["strategy"] == strategy_b)}
    a, b = pick(x), pick(y)
    pairs = [(a[k], b[k]) for k in a.keys() & b.keys()]
    only_a = sum(1 for x_, y_ in pairs if x_ and not y_)
    only_b = sum(1 for x_, y_ in pairs if y_ and not x_)
    ka, kb, n = sum(x_ for x_, _ in pairs), sum(y_ for _, y_ in pairs), len(pairs)
    return {"field": field, "pairs": n, "A": _rate(ka, n), "B": _rate(kb, n),
            "only_A": only_a, "only_B": only_b, "mcnemar_p": mcnemar_exact(only_a, only_b),
            "fisher_p": fisher_exact(ka, n - ka, kb, n - kb)}
