"""E2 (RQ1): mode A (baseline: MFA at login + RBAC, allow until expiry) vs
mode B (continuous, risk-based) on every attack and benign scenario.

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
    ap.add_argument("--traces", action="store_true", help="keep full decision traces (bigger output)")
    a = ap.parse_args(argv)

    scenarios = load_all(only=a.only)
    tasks = []
    for sc in scenarios:
        n = a.attack_seeds if sc.is_attack else a.benign_seeds
        for seed in range(n):
            for mode in ("A", "B"):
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
    cmp_prev = compare_modes(att, "prevented", a.strategy)
    cmp_det = compare_modes(att, "detected", a.strategy)
    cmp_fp = compare_modes(ben, "fp_session", a.strategy)
    errors = [o for o in outcomes if o.get("error")]

    def mode_rate(rows, mode, field):
        xs = [o for o in rows if o["mode"] == mode]
        return fmt_rate(sum(bool(o[field]) for o in xs), len(xs))

    lines = [
        f"# E2 (logic level): mode A vs mode B ({a.strategy})",
        "",
        f"- commit `{git_rev()}`, {time.strftime('%Y-%m-%d %H:%M')}, {len(outcomes)} runs in {time.time() - t0:.0f} s",
        f"- seeds: attacks 0..{a.attack_seeds - 1}, benign 0..{a.benign_seeds - 1}; same seed = same scenario "
        "parameters in both modes (paired design)",
        f"- run errors: {len(errors)}",
        "",
        "## Pooled",
        "",
        md_table(["metric", "mode A", f"mode B ({a.strategy})", "McNemar exact p (paired)", "Fisher p"], [
            ["Prevention@PEP (attacks)", mode_rate(att, "A", "prevented"), mode_rate(att, "B", "prevented"),
             f"{cmp_prev['mcnemar_p']:.2g}", f"{cmp_prev['fisher_p']:.2g}"],
            ["Detection (attacks)", mode_rate(att, "A", "detected"), mode_rate(att, "B", "detected"),
             f"{cmp_det['mcnemar_p']:.2g}", f"{cmp_det['fisher_p']:.2g}"],
            ["Disruptive FP (benign sessions)", mode_rate(ben, "A", "fp_session"), mode_rate(ben, "B", "fp_session"),
             f"{cmp_fp['mcnemar_p']:.2g}", f"{cmp_fp['fisher_p']:.2g}"],
        ]),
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
