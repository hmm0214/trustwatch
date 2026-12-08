"""E2 (RQ1): mode A (baseline: MFA at login + RBAC, allow until expiry) vs
mode B (continuous, risk-based) on every attack and benign scenario.
Mode B+ = mode B policy with MFA at every login like A: A vs B+ isolates what
continuous evaluation adds, independent of the login-MFA choice (ADR-1).

Logic level (offline, deterministic). The live E2 on the VM reuses the same
scenario files; numbers from the two levels are reported separately.

  uv run --with pyyaml --with fakeredis --with httpx --with redis python experiments/run_e2.py \
      --attack-seeds 30 --benign-seeds 50 --workers 6

Output: experiments/runs/<ts>-e2/{outcomes.jsonl, summary.csv, report.md, meta.json}
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from twexp.batch import new_run_dir, printer, run_tasks, write_jsonl  # noqa: E402
from twexp.metrics import aggregate, compare_modes  # noqa: E402
from twexp.report import attack_table, benign_table, md_table, write_csv  # noqa: E402
from twexp.scenario import load_all  # noqa: E402
from twexp.stats import fmt_rate  # noqa: E402


def git_rev() -> str:
    try:
        return subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], text=True).strip()
    except Exception:
        return "unknown"


def main(argv=None) -> Path:
    ap = argparse.ArgumentParser()
    ap.add_argument("--attack-seeds", type=int, default=30)
    ap.add_argument("--benign-seeds", type=int, default=50)
    ap.add_argument("--strategy", default="S5")
    ap.add_argument("--only", nargs="*", help="scenario ids, or ATTACKS / BENIGN")
    ap.add_argument("--workers", type=int, default=None)
    ap.add_argument("--modes", nargs="+", default=["A", "B", "B+"], choices=["A", "B", "B+"])
    ap.add_argument("--traces", action="store_true", help="keep full decision traces (bigger output)")
    a = ap.parse_args(argv)

    scenarios = load_all(only=a.only)
    tasks = []
    for sc in scenarios:
        n = a.attack_seeds if sc.is_attack else a.benign_seeds
        for seed in range(n):
            for mode in a.modes:
                tasks.append({"scenario": sc.id, "mode": mode, "strategy": a.strategy, "seed": seed,
                              "config": "default", "keep_trace": a.traces})
    out_dir = new_run_dir("e2")
    t0 = time.time()
    outcomes = run_tasks(tasks, a.workers, printer("e2 "))
    outcomes.sort(key=lambda o: (o["scenario"], o["mode"], o["seed"]))
    write_jsonl(out_dir / "outcomes.jsonl", outcomes)

    per_sc = aggregate(outcomes)
    pooled = aggregate([{**o, "scenario": "ALL-" + o["label"]} for o in outcomes])
    write_csv(out_dir / "summary.csv", per_sc + pooled)

    att = [o for o in outcomes if o["label"] == "attack"]
    ben = [o for o in outcomes if o["label"] == "benign"]
    errors = [o for o in outcomes if o.get("error")]

    def mode_rate(rows, mode, field):
        xs = [o for o in rows if o["mode"] == mode]
        return fmt_rate(sum(bool(o[field]) for o in xs), len(xs)) if xs else "–"

    pairs = [(x, y) for i, x in enumerate(a.modes) for y in a.modes[i + 1:]]
    metric_rows, test_rows = [], []
    for name, rows, field in (("Prevention@PEP (attacks)", att, "prevented"),
                              ("Detection (attacks)", att, "detected"),
                              ("Disruptive FP (benign sessions)", ben, "fp_session")):
        metric_rows.append([name] + [mode_rate(rows, m, field) for m in a.modes])
        for x, y in pairs:
            c = compare_modes(rows, field, a.strategy, x, y)
            test_rows.append([name, f"{x} vs {y}", c["pairs"], c["only_A"], c["only_B"],
                              f"{c['mcnemar_p']:.2g}", f"{c['fisher_p']:.2g}"])
    label = {"A": "mode A", "B": f"mode B ({a.strategy})", "B+": f"mode B+ ({a.strategy}, MFA at login)"}

    lines = [
        f"# E2 (logic level): modes {', '.join(a.modes)} ({a.strategy})",
        "",
        f"- commit `{git_rev()}`, {time.strftime('%Y-%m-%d %H:%M')}, {len(outcomes)} runs in {time.time() - t0:.0f} s",
        f"- seeds: attacks 0..{a.attack_seeds - 1}, benign 0..{a.benign_seeds - 1}; same seed = same scenario "
        "parameters in every mode (paired design)",
        "- mode B+ = mode B policy and re-evaluation, but MFA at every login like mode A (ADR-1 comparison)",
        f"- run errors: {len(errors)}",
        "",
        "## Pooled",
        "",
        md_table(["metric"] + [label[m] for m in a.modes], metric_rows),
        "",
        md_table(["metric", "pair", "pairs", "only first", "only second", "McNemar exact p", "Fisher p"],
                 test_rows),
        "",
        benign_table([r for r in pooled if "FPR" in r]),
        "",
        "## Attacks per scenario",
        "",
        attack_table(per_sc),
        "",
        "## Benign per scenario",
        "",
        benign_table(per_sc),
        "",
        "Definitions: docs/experiment-protocol.md. Rates are Wilson 95% intervals; times are medians with "
        "percentile-bootstrap 95% CI, in simulated seconds from attack start.",
    ]
    if errors:
        lines += ["", "## Errors", ""] + [f"- {o['scenario']} {o['mode']} seed {o['seed']}: {o['error']}"
                                          for o in errors[:20]]
    (out_dir / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (out_dir / "meta.json").write_text(json.dumps({"args": vars(a), "commit": git_rev(),
                                                   "scenarios": [s.id for s in scenarios]}, indent=2))
    print(f"report: {out_dir / 'report.md'}")
    return out_dir


if __name__ == "__main__":
    main()
