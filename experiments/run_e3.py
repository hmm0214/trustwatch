"""E3: sensitivity analysis (RQ2) and re-evaluation strategies (RQ3), logic level.

  sweep       aggregation x smoothing x alpha x threshold level (+ weight profiles, one at a time)
              -> detection / prevention vs disruptive FP, false alarms and MFA friction per config
  strategies  S1..S5 on the same seeds -> MTTD, MTTE, evaluations per minute (cost)

  uv run --with pyyaml --with fakeredis --with httpx --with redis python experiments/run_e3.py sweep --seeds 10
  uv run ... python experiments/run_e3.py strategies --seeds 20

Thresholds are swept as one level s with fixed band gaps, so the four bands keep
their order: monitor = s-20, step_up = s, restrict = s+20, revoke = s+35 (capped
at 101 = never by score alone; critical overrides still revoke). s = 50 is the default.
"""
from __future__ import annotations

import argparse
import itertools
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from run_e2 import git_rev  # noqa: E402
from twexp.batch import new_run_dir, printer, run_tasks, write_jsonl  # noqa: E402
from twexp.metrics import aggregate  # noqa: E402
from twexp.report import attack_table, benign_table, md_table, write_csv  # noqa: E402
from twexp.scenario import load_all  # noqa: E402

WEIGHT_PROFILES = {
    "default": None,
    "equal": {"identity": 0.2, "device": 0.2, "session": 0.2, "network": 0.2, "temporal": 0.2},
    "device-heavy": {"identity": 0.15, "device": 0.40, "session": 0.25, "network": 0.10, "temporal": 0.10},
    "session-heavy": {"identity": 0.15, "device": 0.20, "session": 0.45, "network": 0.10, "temporal": 0.10},
    "advisor-4group": {"identity": 0.20, "device": 0.25, "session": 0.30, "network": 0.15, "temporal": 0.0},
}


def bands(s: int) -> dict:
    return {"monitor": s - 20, "step_up": s, "restrict": min(101, s + 20), "revoke": min(101, s + 35)}


def sweep_configs(a) -> list[dict]:
    cfgs = []
    for agg, sm, alpha, s in itertools.product(a.aggregation, a.smoothing, a.alpha, a.level):
        cfgs.append({"name": f"{agg}|{sm}|a={alpha}|s={s}|w=default",
                     "aggregation": agg, "smoothing": sm, "alpha": alpha, "level": s, "weights": "default",
                     "risk": {"aggregation": agg, "smoothing": sm, "alpha": alpha}, "thresholds": bands(s)})
    for w, prof in WEIGHT_PROFILES.items():     # one-at-a-time around the default point
        if w == "default":
            continue
        cfgs.append({"name": f"weighted_max|asymmetric|a=0.6|s=50|w={w}", "aggregation": "weighted_max",
                     "smoothing": "asymmetric", "alpha": 0.6, "level": 50, "weights": w,
                     "risk": {"weights": prof}, "thresholds": bands(50)})
    return cfgs


def cmd_sweep(a) -> Path:
    scenarios = load_all(only=a.only)
    cfgs = sweep_configs(a)
    tasks = [{"scenario": sc.id, "mode": "B", "strategy": "S5", "seed": seed, "config": c["name"],
              "thresholds": c["thresholds"], "risk": c["risk"]}
             for c in cfgs for sc in scenarios for seed in range(a.seeds)]
    out = new_run_dir("e3-sweep")
    t0 = time.time()
    outcomes = run_tasks(tasks, a.workers, printer("sweep "))
    write_jsonl(out / "outcomes.jsonl", outcomes)
    rows = aggregate([{**o, "scenario": o["label"]} for o in outcomes], by=("config", "scenario"))
    write_csv(out / "summary.csv", rows)

    by_cfg: dict[str, dict] = {}
    for r in rows:
        by_cfg.setdefault(r["config"], {}).update(r)
    meta = {c["name"]: c for c in cfgs}
    table = []
    for name, r in by_cfg.items():
        c = meta[name]
        table.append({"config": name, "agg": c["aggregation"], "smooth": c["smoothing"], "alpha": c["alpha"],
                      "s": c["level"], "w": c["weights"], "prev": r["Prevention"]["p"], "adr": r["ADR"]["p"],
                      "fpr": r["FPR"]["p"], "alarm": r["FalseAlarm"]["p"], "mfa100": r["MFA_per100"],
                      "risk_su100": r["RiskStepUp_per100"], "mttd": r["MTTD"].get("median")})
    table.sort(key=lambda x: (-x["prev"], x["fpr"], x["risk_su100"]))
    # Pareto front on (prevention up, disruptive FP down, risk step-ups down)
    front = [t for t in table if not any(
        o["prev"] >= t["prev"] and o["fpr"] <= t["fpr"] and o["risk_su100"] <= t["risk_su100"]
        and (o["prev"], -o["fpr"], -o["risk_su100"]) != (t["prev"], -t["fpr"], -t["risk_su100"]) for o in table)]

    def fmt(t):
        return [t["agg"], t["smooth"], t["alpha"], t["s"], t["w"], f"{t['prev']:.1%}", f"{t['adr']:.1%}",
                f"{t['fpr']:.1%}", f"{t['alarm']:.1%}", f"{t['mfa100']:.1f}", f"{t['risk_su100']:.1f}",
                "–" if t["mttd"] is None else f"{t['mttd']:.1f}"]

    hdr = ["aggregation", "smoothing", "α", "level s", "weights", "Prevention", "ADR", "FPR", "False alarm",
           "MFA/100", "risk step-up/100", "MTTD med"]
    default = next(t for t in table if t["config"] == "weighted_max|asymmetric|a=0.6|s=50|w=default")
    lines = [f"# E3 sweep (RQ2), logic level, mode B / S5",
             "", f"- commit `{git_rev()}`, {len(cfgs)} configs × {len(scenarios)} scenarios × {a.seeds} seeds "
             f"= {len(outcomes)} runs in {time.time() - t0:.0f} s",
             "- bands for level s: monitor s-20, step-up s, restrict s+20, revoke s+35 (101 = never by score)",
             "", "## Default configuration", "", md_table(hdr, [fmt(default)]),
             "", "## Pareto front (prevention ↑, disruptive FP ↓, risk step-ups ↓)", "",
             md_table(hdr, [fmt(t) for t in front]),
             "", "## Aggregation × smoothing at s = 50, α = 0.6", "",
             md_table(hdr, [fmt(t) for t in table if t["s"] == 50 and t["alpha"] == 0.6 and t["w"] == "default"]),
             "", "## Weight profiles (one at a time, default otherwise)", "",
             md_table(hdr, [fmt(t) for t in table if t["s"] == 50 and t["alpha"] == 0.6
                            and t["agg"] == "weighted_max" and t["smooth"] == "asymmetric"]),
             "", "## All configurations", "", md_table(hdr, [fmt(t) for t in table])]
    (out / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (out / "meta.json").write_text(json.dumps({"args": vars(a), "commit": git_rev(), "configs": cfgs}, indent=2))
    print(f"report: {out / 'report.md'}")
    return out


def cmd_strategies(a) -> Path:
    scenarios = load_all(only=a.only)
    tasks = [{"scenario": sc.id, "mode": "B", "strategy": st, "seed": seed, "config": st}
             for st in a.strategies for sc in scenarios for seed in range(a.seeds)]
    out = new_run_dir("e3-strategies")
    t0 = time.time()
    outcomes = run_tasks(tasks, a.workers, printer("strategies "))
    write_jsonl(out / "outcomes.jsonl", outcomes)
    per = aggregate(outcomes, by=("scenario", "strategy"))
    pooled = aggregate([{**o, "scenario": "ALL-" + o["label"]} for o in outcomes], by=("scenario", "strategy"))
    write_csv(out / "summary.csv", per + pooled)
    lines = [f"# E3 strategies (RQ3), logic level, mode B", "",
             f"- commit `{git_rev()}`, {len(outcomes)} runs in {time.time() - t0:.0f} s; times in simulated seconds",
             "- S1 per request · S2 sweep 5 s · S3 sweep 30 s · S4 events + cache · "
             "S5 events + per-request for sensitivity ≥ 2 + heartbeat sweep 5 s",
             "- cost = risk evaluations per simulated minute of session time (all sessions of a run)",
             "", "## Pooled", "", attack_table(pooled, ("scenario", "strategy")), "",
             benign_table(pooled, ("scenario", "strategy")),
             "", "## Attacks per scenario", "", attack_table(per, ("scenario", "strategy")),
             "", "## Benign per scenario", "", benign_table(per, ("scenario", "strategy"))]
    (out / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (out / "meta.json").write_text(json.dumps({"args": vars(a), "commit": git_rev()}, indent=2))
    print(f"report: {out / 'report.md'}")
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sweep")
    s.add_argument("--seeds", type=int, default=10)
    s.add_argument("--aggregation", nargs="+", default=["weighted", "weighted_max"])
    s.add_argument("--smoothing", nargs="+", default=["symmetric", "asymmetric"])
    s.add_argument("--alpha", nargs="+", type=float, default=[0.2, 0.4, 0.6, 0.8])
    s.add_argument("--level", nargs="+", type=int, default=[40, 45, 50, 55, 60])
    t = sub.add_parser("strategies")
    t.add_argument("--seeds", type=int, default=20)
    t.add_argument("--strategies", nargs="+", default=["S1", "S2", "S3", "S4", "S5"])
    for p in (s, t):
        p.add_argument("--only", nargs="*")
        p.add_argument("--workers", type=int, default=None)
    a = ap.parse_args(argv)
    return cmd_sweep(a) if a.cmd == "sweep" else cmd_strategies(a)


if __name__ == "__main__":
    main()
