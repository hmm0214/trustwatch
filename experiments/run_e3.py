"""E3: sensitivity analysis (RQ2) and re-evaluation strategies (RQ3), logic level.

  sweep       aggregation x smoothing x alpha x threshold level (+ weight profiles, one at a time)
              -> detection / prevention vs disruptive FP, false alarms and MFA friction per config
  strategies  S1..S5 on the same seeds -> MTTD, MTTE, evaluations per minute (cost)
  roc         aggregation x smoothing with enforcement OFF (every band 101): peak R_t per
              session -> ROC curve and AUC with paired stratified bootstrap CIs (H2)
  ablation    drop one signal group at a time (and the critical overrides): operational
              metrics at the default bands + AUC with enforcement off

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
from twexp.stats import auc_bootstrap, roc_points  # noqa: E402
from twexp.report import attack_table, benign_table, md_table, write_csv  # noqa: E402
from twexp.scenario import load_all  # noqa: E402

WEIGHT_PROFILES = {
    "default": None,
    "equal": {"identity": 0.2, "device": 0.2, "session": 0.2, "network": 0.2, "temporal": 0.2},
    "device-heavy": {"identity": 0.15, "device": 0.40, "session": 0.25, "network": 0.10, "temporal": 0.10},
    "session-heavy": {"identity": 0.15, "device": 0.20, "session": 0.45, "network": 0.10, "temporal": 0.10},
    "outline-4group": {"identity": 0.20, "device": 0.25, "session": 0.30, "network": 0.15, "temporal": 0.0},
}


NO_ACT = {"monitor": 101, "step_up": 101, "restrict": 101, "revoke": 101}   # detector view: never act
GROUP_NAMES = ("identity", "device", "session", "network", "temporal")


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

    # operating curve over the swept levels s: x = false-alarm rate, y = prevention
    curves = {}
    for t in table:
        if t["w"] == "default":
            curves.setdefault((t["agg"], t["smooth"], t["alpha"]), []).append((t["alarm"], t["prev"], t["s"]))
    op_rows = []
    for (agg, sm, al), pts in sorted(curves.items()):
        xy = sorted([(0.0, 0.0)] + [(x, y) for x, y, _ in pts] + [(1.0, 1.0)])
        area = sum((x1 - x0) * (y0 + y1) / 2 for (x0, y0), (x1, y1) in itertools.pairwise(xy))
        op_rows.append([agg, sm, al, len(pts), f"{area:.3f}",
                        "; ".join(f"s={lv}: ({x:.0%}, {y:.0%})" for x, y, lv in sorted(pts, key=lambda p: p[2]))])

    def fmt(t):
        return [t["agg"], t["smooth"], t["alpha"], t["s"], t["w"], f"{t['prev']:.1%}", f"{t['adr']:.1%}",
                f"{t['fpr']:.1%}", f"{t['alarm']:.1%}", f"{t['mfa100']:.1f}", f"{t['risk_su100']:.1f}",
                "–" if t["mttd"] is None else f"{t['mttd']:.1f}"]

    hdr = ["aggregation", "smoothing", "α", "level s", "weights", "Prevention", "ADR", "FPR", "False alarm",
           "MFA/100", "risk step-up/100", "MTTD med"]
    default = next(t for t in table if t["config"] == "weighted_max|asymmetric|a=0.6|s=50|w=default")
    lines = ["# E3 sweep (RQ2), logic level, mode B / S5",
             "", f"- commit `{git_rev()}`, {len(cfgs)} configs × {len(scenarios)} scenarios × {a.seeds} seeds "
             f"= {len(outcomes)} runs in {time.time() - t0:.0f} s",
             "- bands for level s: monitor s-20, step-up s, restrict s+20, revoke s+35 (101 = never by score)",
             "", "## Default configuration", "", md_table(hdr, [fmt(default)]),
             "", "## Pareto front (prevention ↑, disruptive FP ↓, risk step-ups ↓)", "",
             md_table(hdr, [fmt(t) for t in front]),
             "", "## Aggregation × smoothing at s = 50, α = 0.6", "",
             md_table(hdr, [fmt(t) for t in table if t["s"] == 50 and t["alpha"] == 0.6 and t["w"] == "default"]),
             "", "## Operating curve per (aggregation, smoothing, α): prevention vs false-alarm rate over s", "",
             "Trapezoid area through (0,0), the swept levels and (1,1); coarse when few levels are swept "
             "(use --level 20 25 ... 90). The exact detector ROC is `run_e3.py roc`.", "",
             md_table(["aggregation", "smoothing", "α", "levels", "area", "points (false alarm, prevention)"],
                      op_rows),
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
    lines = ["# E3 strategies (RQ3), logic level, mode B", "",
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


KNOWN_UNDETECTABLE = {"A8"}   # no context signal by design (threat model §4): caps AUC near 1 - 1/9


def _units(outcomes: list[dict], config: str, label: str, exclude=()) -> list[dict]:
    return sorted((o for o in outcomes if o["config"] == config and o["label"] == label
                   and o["scenario"] not in exclude), key=lambda o: (o["scenario"], o["seed"]))


def _auc_block(outcomes: list[dict], names: list[str], n_boot: int, exclude=()) -> tuple[dict, dict, dict]:
    pos = {n: [o["peak_risk"] for o in _units(outcomes, n, "attack", exclude)] for n in names}
    neg = {n: [o["peak_risk"] for o in _units(outcomes, n, "benign")] for n in names}
    return auc_bootstrap(pos, neg, n_boot=n_boot), pos, neg


def _tpr_at(pos, neg, max_fpr):
    best = (0.0, None)
    for fpr, tpr, t in roc_points(pos, neg):
        if fpr <= max_fpr and tpr > best[0]:
            best = (tpr, t)
    return best


def cmd_roc(a) -> Path:
    scenarios = load_all(only=a.only)
    cfgs = [{"name": f"{agg}|{sm}|a={al}", "risk": {"aggregation": agg, "smoothing": sm, "alpha": al}}
            for agg, sm, al in itertools.product(a.aggregation, a.smoothing, a.alpha)]
    tasks = [{"scenario": sc.id, "mode": "B", "strategy": "S5", "seed": seed, "config": c["name"],
              "thresholds": NO_ACT, "risk": c["risk"]}
             for c in cfgs for sc in scenarios for seed in range(a.seeds)]
    out = new_run_dir("e3-roc")
    t0 = time.time()
    outcomes = run_tasks(tasks, a.workers, printer("roc "))
    write_jsonl(out / "outcomes.jsonl", outcomes)
    names = [c["name"] for c in cfgs]
    res, pos, neg = _auc_block(outcomes, names, a.boot)
    res_x, _, _ = _auc_block(outcomes, names, a.boot, KNOWN_UNDETECTABLE)
    rows = []
    for n in names:
        auc_, lo, hi = res[n]
        cells = [n, f"{auc_:.3f} [{lo:.3f}, {hi:.3f}]", "{:.3f} [{:.3f}, {:.3f}]".format(*res_x[n])]
        for f in (0.01, 0.05, 0.10):
            tpr, t = _tpr_at(pos[n], neg[n], f)
            cells.append(f"{tpr:.1%}" + ("" if t is None else f" (≥{t:.0f})"))
        rows.append(cells)
    diffs = [[k, f"{v[0]:+.3f}", f"[{v[1]:+.3f}, {v[2]:+.3f}]", "yes" if v[1] > 0 or v[2] < 0 else "no",
              "{:+.3f} [{:+.3f}, {:+.3f}]".format(*res_x[k])]
             for k, v in res.items() if " - " in k]
    with open(out / "roc_points.csv", "w", encoding="utf-8") as f:
        f.write("config,fpr,tpr,threshold\n")
        for n in names:
            for fpr, tpr, t in roc_points(pos[n], neg[n]):
                f.write(f"{n},{fpr:.5f},{tpr:.5f},{t}\n")
    per_sc = []
    for sc in scenarios:
        cells = [sc.id, sc.label]
        for n in names:
            xs = sorted(o["peak_risk"] for o in outcomes if o["config"] == n and o["scenario"] == sc.id)
            cells.append(f"{xs[len(xs) // 2]:.0f} ({xs[0]:.0f}–{xs[-1]:.0f})" if xs else "–")
        per_sc.append(cells)
    lines = ["# E3 ROC (RQ2, H2), logic level, mode B / S5, enforcement off", "",
             f"- commit `{git_rev()}`, {len(cfgs)} configs × {len(scenarios)} scenarios × {a.seeds} seeds "
             f"= {len(outcomes)} runs in {time.time() - t0:.0f} s; errors: {sum(1 for o in outcomes if o.get('error'))}",
             "- every band set to 101, so no step-up, restrict or revoke changes the trajectory; the score is "
             "the peak R_t of the attacked session after attack start (attack) or of any session (benign)",
             f"- positives: {len(next(iter(pos.values())))} attack runs; negatives: "
             f"{len(next(iter(neg.values())))} benign runs; AUC CI: stratified paired bootstrap, "
             f"{a.boot} resamples, seed 7",
             "", "## AUC and detection rate at a false-alarm budget", "",
             md_table(["config", "AUC [95% CI]", "AUC without A8", "TPR @ FPR≤1% (threshold)", "TPR @ FPR≤5%",
                       "TPR @ FPR≤10%"], rows),
             "", "A8 (slow exfiltration from the user's own device) leaves no context signal, so its 30 runs "
             "score 0 and cap every AUC near 0.89; the second column leaves them out.",
             "", "## Paired AUC differences", "",
             md_table(["difference", "ΔAUC", "95% CI", "CI excludes 0", "ΔAUC without A8 [95% CI]"], diffs),
             "", "## Peak risk per scenario: median (min–max)", "",
             md_table(["scenario", "label"] + names, per_sc),
             "", "ROC points for plotting: `roc_points.csv`."]
    (out / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (out / "meta.json").write_text(json.dumps({"args": vars(a), "commit": git_rev(), "configs": cfgs}, indent=2))
    print(f"report: {out / 'report.md'}")
    return out


def cmd_ablation(a) -> Path:
    scenarios = load_all(only=a.only)
    variants = [("full", {})] + [(f"-{g}", {"disabled_groups": [g]}) for g in GROUP_NAMES] \
        + [("-overrides", {"overrides_enabled": False})]
    tasks = []
    for name, risk in variants:
        for view, thr in (("op", bands(50)), ("det", NO_ACT)):
            tasks += [{"scenario": sc.id, "mode": "B", "strategy": "S5", "seed": seed, "config": f"{name}|{view}",
                       "thresholds": thr, "risk": risk} for sc in scenarios for seed in range(a.seeds)]
    out = new_run_dir("e3-ablation")
    t0 = time.time()
    outcomes = run_tasks(tasks, a.workers, printer("ablation "))
    write_jsonl(out / "outcomes.jsonl", outcomes)
    res, _, _ = _auc_block(outcomes, [f"{n}|det" for n, _ in variants], a.boot)
    res_x, _, _ = _auc_block(outcomes, [f"{n}|det" for n, _ in variants], a.boot, KNOWN_UNDETECTABLE)
    rows = aggregate([{**o, "scenario": o["label"]} for o in outcomes if o["config"].endswith("|op")],
                     by=("config",))
    by = {r["config"]: r for r in rows}
    full = by["full|op"]["Prevention"]["p"]
    table = []
    for n, _ in variants:
        r = by[f"{n}|op"]
        au, lo, hi = res[f"{n}|det"]
        dd = "" if n == "full" else (f"{res['full|det'][0] - au:+.3f}")
        table.append([n, f"{r['Prevention']['p']:.1%}", f"{r['Prevention']['p'] - full:+.1%}",
                      f"{r['ADR']['p']:.1%}", f"{r['FPR']['p']:.1%}", f"{r['FalseAlarm']['p']:.1%}",
                      f"{r['MFA_per100']:.1f}", f"{au:.3f} [{lo:.3f}, {hi:.3f}]", dd,
                      "{:.3f} [{:.3f}, {:.3f}]".format(*res_x[f"{n}|det"])])
    # which group carries which attack: prevention per attack scenario
    att = [sc for sc in scenarios if sc.label == "attack"]
    mat = []
    for n, _ in variants:
        cells = [n]
        for sc in att:
            os_ = [o for o in outcomes if o["config"] == f"{n}|op" and o["scenario"] == sc.id]
            cells.append(f"{sum(o['prevented'] for o in os_)}/{len(os_)}")
        mat.append(cells)
    ben = [sc for sc in scenarios if sc.label == "benign"]
    bmat = []
    for n, _ in variants:
        cells = [n]
        for sc in ben:
            os_ = [o for o in outcomes if o["config"] == f"{n}|op" and o["scenario"] == sc.id]
            cells.append(f"{sum(o['false_alarm'] for o in os_)}/{len(os_)}")
        bmat.append(cells)
    lines = ["# E3 ablation (RQ2), logic level, mode B / S5, weighted_max + asymmetric EWMA", "",
             f"- commit `{git_rev()}`, {len(variants)} variants × 2 views × {len(scenarios)} scenarios × "
             f"{a.seeds} seeds = {len(outcomes)} runs in {time.time() - t0:.0f} s; "
             f"errors: {sum(1 for o in outcomes if o.get('error'))}",
             "- `-g`: rules of group g fire no points (critical overrides kept); `-overrides`: all groups, "
             "no critical override",
             "- operational view: default bands (30/50/70/85); AUC: enforcement off (peak R_t), "
             f"stratified bootstrap {a.boot} resamples",
             "", "## Summary", "",
             md_table(["variant", "Prevention", "Δ vs full", "ADR", "FPR (disruptive)", "False alarm",
                       "MFA/100", "AUC [95% CI]", "ΔAUC full − variant", "AUC without A8"], table),
             "", "## Prevention per attack scenario (operational)", "",
             md_table(["variant"] + [sc.id for sc in att], mat),
             "", "## False alarms per benign scenario (operational)", "",
             md_table(["variant"] + [sc.id for sc in ben], bmat)]
    (out / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (out / "meta.json").write_text(json.dumps({"args": vars(a), "commit": git_rev(),
                                               "variants": dict(variants)}, indent=2))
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
    r = sub.add_parser("roc")
    r.add_argument("--seeds", type=int, default=30)
    r.add_argument("--aggregation", nargs="+", default=["weighted", "weighted_max"])
    r.add_argument("--smoothing", nargs="+", default=["symmetric", "asymmetric"])
    r.add_argument("--alpha", nargs="+", type=float, default=[0.6])
    b = sub.add_parser("ablation")
    b.add_argument("--seeds", type=int, default=20)
    for p in (r, b):
        p.add_argument("--boot", type=int, default=2000)
    for p in (s, t, r, b):
        p.add_argument("--only", nargs="*")
        p.add_argument("--workers", type=int, default=None)
    a = ap.parse_args(argv)
    return {"sweep": cmd_sweep, "strategies": cmd_strategies, "roc": cmd_roc, "ablation": cmd_ablation}[a.cmd](a)


if __name__ == "__main__":
    main()
