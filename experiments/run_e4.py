"""E4: missing data. How long may device heartbeats be silent before the system acts,
and what does that cost a legitimate user whose laptop sleeps or whose VPN reconnects?

The same gap length g is forced on both sides, other params still come from the seed:
  B3  (benign)  heartbeats stop for `gap` seconds, then the user goes on working
  A5b (attack)  the device agent is killed; after `silence` seconds the session reads
                sensitive data

  uv run --with pyyaml --with fakeredis --with httpx --with redis python experiments/run_e4.py --seeds 20
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from run_e2 import git_rev  # noqa: E402
from twexp.batch import new_run_dir, printer, run_tasks, write_jsonl  # noqa: E402
from twexp.metrics import aggregate  # noqa: E402
from twexp.report import md_table, write_csv  # noqa: E402

PARAM = {"B3": "gap", "A5b": "silence"}


def main(argv=None) -> Path:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", type=int, default=20)
    ap.add_argument("--gaps", nargs="+", type=int, default=list(range(10, 181, 10)))
    ap.add_argument("--strategies", nargs="+", default=["S5", "S1"])
    ap.add_argument("--workers", type=int, default=None)
    a = ap.parse_args(argv)

    tasks = [{"scenario": sc, "mode": "B", "strategy": st, "seed": seed, "config": f"{st}|g={g}",
              "params_override": {p: g}}
             for st in a.strategies for g in a.gaps for sc, p in PARAM.items() for seed in range(a.seeds)]
    out = new_run_dir("e4-heartbeat")
    t0 = time.time()
    outcomes = run_tasks(tasks, a.workers, printer("e4 "))
    write_jsonl(out / "outcomes.jsonl", outcomes)
    rows = aggregate(outcomes, by=("config", "scenario"))
    write_csv(out / "summary.csv", rows)
    by = {(r["config"], r["scenario"]): r for r in rows}

    def pct(x):
        return f"{x['p']:.0%} [{x['lo']:.0%}, {x['hi']:.0%}]"

    sections = []
    for st in a.strategies:
        table = []
        for g in a.gaps:
            b, at = by[(f"{st}|g={g}", "B3")], by[(f"{st}|g={g}", "A5b")]
            mtte = at["MTTE"]
            table.append([g, pct(at["Prevention"]), pct(at["ADR"]),
                          "–" if not mtte["n"] else f"{mtte['median']:.0f}", f"{at['leaked_mean']:.2f}",
                          pct(b["FPR"]), pct(b["FalseAlarm"]), f"{b['StepUp_per100']:.0f}"])
        sections += [f"## Strategy {st}", "",
                     md_table(["gap g (s)", "A5b Prevention", "A5b ADR", "A5b MTTE med (s, from agent stop)",
                               "A5b leaked/run", "B3 FPR (disruptive)", "B3 false alarm", "B3 step-ups/100"],
                              table), ""]
    lines = ["# E4 heartbeat gap (missing data), logic level, mode B", "",
             f"- commit `{git_rev()}`, {len(a.strategies)} strategies × {len(a.gaps)} gaps × 2 scenarios × "
             f"{a.seeds} seeds = {len(outcomes)} runs in {time.time() - t0:.0f} s; "
             f"errors: {sum(1 for o in outcomes if o.get('error'))}",
             "- the same gap g is forced on B3 (`gap`) and A5b (`silence`); B3 reads `internal` "
             "(sensitivity 1), A5b reads `sensitive` (2): by design a missing heartbeat blocks sensitivity ≥ 2 "
             "only and never revokes (ADR in docs/policy.md)",
             "- A5b MTTE counts from attack start = agent stop; the first objective request comes g seconds later",
             ""] + sections
    (out / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (out / "meta.json").write_text(json.dumps({"args": vars(a), "commit": git_rev()}, indent=2))
    print(f"report: {out / 'report.md'}")
    return out


if __name__ == "__main__":
    main()
