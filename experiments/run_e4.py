"""E4: missing data. How long may device heartbeats be silent before the system acts,
and what does that cost a legitimate user whose laptop sleeps or whose VPN reconnects?

The same gap length g is forced on both sides, other params still come from the seed:
  B3  (benign)  heartbeats stop for `gap` seconds, then the user goes on working
  A5b (attack)  the device agent is killed; after `silence` seconds the session reads
                sensitive data

  uv run --with pyyaml --with fakeredis --with httpx --with redis python experiments/run_e4.py --seeds 20
  ... run_e4.py --missing 20 30 45 60 90 --gaps 10 20 30 45 60 90 120 [--hb-action step_up]   (E4b)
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
# E4b: the legitimate side reads the same sensitivity as the attacker (bob, manager, LoA2 login),
# so that lowering the MISSING threshold shows its real cost to users of sensitive data.
B3_SENSITIVE = {"user": "bob", "resource": "sensitive", "acr": "gold"}


def threshold_sweep(a) -> Path:
    """E4b: heartbeat_missing_s x gap g, A5b (silence = g) vs B3 reading sensitive data (gap = g), S5."""
    tasks = [{"scenario": sc, "mode": "B", "strategy": "S5", "seed": seed, "config": f"T={t}|g={g}",
              "telemetry": {"heartbeat_missing_s": float(t)},
              "policy": {"heartbeat_missing_action": a.hb_action},
              "params_override": {"silence": g} if sc == "A5b" else
              ({"gap": g, **B3_SENSITIVE} if a.legit == "sensitive" else {"gap": g})}
             for t in a.missing for g in a.gaps for sc in ("A5b", "B3") for seed in range(a.seeds)]
    out = new_run_dir(f"e4b-missing-threshold-{a.hb_action}" + ("" if a.legit == "sensitive" else "-b3internal"))
    t0 = time.time()
    outcomes = run_tasks(tasks, a.workers, printer("e4b "))
    write_jsonl(out / "outcomes.jsonl", outcomes)
    rows = aggregate(outcomes, by=("config", "scenario"))
    write_csv(out / "summary.csv", rows)
    by = {(r["config"], r["scenario"]): r for r in rows}

    def pct(x):
        return f"{x['p']:.0%} [{x['lo']:.0%}, {x['hi']:.0%}]"

    summary, sections = [], []
    for t in a.missing:
        table, blind, tolerate = [], [], []
        for g in a.gaps:
            at, b = by[(f"T={t}|g={g}", "A5b")], by[(f"T={t}|g={g}", "B3")]
            table.append([g, pct(at["Prevention"]), f"{at['leaked_mean']:.2f}", pct(b["FPR"]),
                          pct(b["FalseAlarm"]), f"{b['StepUp_per100']:.0f}"])
            if at["Prevention"]["p"] < 1:
                blind.append(g)
            if b["FPR"]["p"] == 0:
                tolerate.append(g)
        summary.append([t, f"≤ {max(blind)} s" if blind else "none", f"≤ {max(tolerate)} s" if tolerate else "none"])
        lg = "B3s" if a.legit == "sensitive" else "B3"
        sections += [f"## heartbeat_missing_s = {t} s", "",
                     md_table(["gap g (s)", "A5b Prevention", "A5b leaked/run", f"{lg} FPR (disruptive)",
                               f"{lg} false alarm", f"{lg} step-ups/100"], table), ""]
    lines = ["# E4b heartbeat-missing threshold, logic level, mode B / S5", "",
             f"- commit `{git_rev()}`, {len(a.missing)} thresholds × {len(a.gaps)} gaps × 2 scenarios × "
             f"{a.seeds} seeds = {len(outcomes)} runs in {time.time() - t0:.0f} s; "
             f"errors: {sum(1 for o in outcomes if o.get('error'))}",
             "- A5b: the device agent is killed, the attacker reads `sensitive` g seconds later",
             ("- B3s: bob logs in at LoA2 and reads `sensitive`; heartbeats stop for g seconds "
              "(laptop sleep, VPN reconnect), then he goes on working" if a.legit == "sensitive" else
              "- legitimate side: plain B3 (alice or bob, default login, reads `internal`; no heartbeat "
              "requirement, so only risk points and the PA's proactive actions can disturb it)"),
             "- stale threshold fixed at 15 s; only `heartbeat_missing_s` changes",
             f"- heartbeat MISSING on a resource that requires it: **{a.hb_action}** "
             "(step_up: only an MFA done after the agent went silent, in the same bound context, answers it)", "",
             "## Trade-off", "",
             md_table(["heartbeat_missing_s", "attacker gaps not fully blocked (blind window)",
                       "legitimate gaps with no disruption"], summary), ""] + sections
    (out / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (out / "meta.json").write_text(json.dumps({"args": vars(a), "commit": git_rev()}, indent=2))
    print(f"report: {out / 'report.md'}")
    return out


def main(argv=None) -> Path:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", type=int, default=20)
    ap.add_argument("--gaps", nargs="+", type=int, default=list(range(10, 181, 10)))
    ap.add_argument("--strategies", nargs="+", default=["S5", "S1"])
    ap.add_argument("--missing", nargs="+", type=int, default=None,
                    help="E4b: sweep heartbeat_missing_s over these values (S5 only)")
    ap.add_argument("--legit", choices=["sensitive", "internal"], default="sensitive",
                    help="E4b: what the legitimate side (B3) reads")
    ap.add_argument("--hb-action", choices=["deny", "step_up"], default="step_up",
                    help="E4b: policy action when the heartbeat is MISSING on a resource that requires it")
    ap.add_argument("--workers", type=int, default=None)
    a = ap.parse_args(argv)
    if a.missing:
        return threshold_sweep(a)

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
