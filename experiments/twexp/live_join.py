"""Join live runs with the audit database, then compute the same metrics as the logic level.

Runs in the `analyst` container (internal network, read access to Postgres):

    docker compose run --rm analyst python -m twexp.live_join experiments/runs/<dir-A> experiments/runs/<dir-B>

For each run: risk updates >= monitor band and PA enforcement for the run's sids
within [t_start, t_end] become `flags` / `actions`; per-request R_t and R_eff are
filled from the decision rows by request id. Writes outcomes.jsonl + report.md
next to the first run directory's parent (a new <ts>-live-e2 directory).
"""
from __future__ import annotations

import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import psycopg

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "experiments"))

from twexp.metrics import aggregate, compare_modes, outcome  # noqa: E402
from twexp.report import attack_table, benign_table, write_csv  # noqa: E402

DSN = os.getenv("TW_PG_AUDIT_DSN", "postgresql://keycloak:tw-lab-pg@postgres:5432/trustwatch")


def monitor_threshold() -> float:
    d = json.loads((ROOT / "deploy" / "opa" / "bundle" / "trustwatch" / "data.json").read_text(encoding="utf-8"))
    return float(d["policy"]["thresholds"]["monitor"])


def _dt(t: float) -> datetime:
    return datetime.fromtimestamp(t, tz=timezone.utc)


def enrich(cur, run: dict, monitor: float) -> dict:
    sids = [s for s in run.get("sids", []) if s]
    lo, hi = _dt(run["t_start"] - 1), _dt(run["t_end"] + 5)
    if sids:
        rows = cur.execute("SELECT extract(epoch FROM ts), sid, score, override, trigger FROM risk_updates "
                           "WHERE sid = ANY(%s) AND ts BETWEEN %s AND %s ORDER BY ts", (sids, lo, hi)).fetchall()
        run["evaluations"] = len(rows)
        run["flags"] = [{"t": float(t), "sid": sid, "score": sc, "override": ov, "trigger": tr}
                        for t, sid, sc, ov, tr in rows if sc >= monitor or ov]
        acts = cur.execute("SELECT extract(epoch FROM ts), sid, action, source FROM enforcement "
                           "WHERE sid = ANY(%s) AND ts BETWEEN %s AND %s ORDER BY ts", (sids, lo, hi)).fetchall()
        run["actions"] = [{"t": float(t), "sid": sid, "action": a, "source": src} for t, sid, a, src in acts]
    ids = [r["request_id"] for r in run["records"] if r.get("request_id")]
    if ids:
        by_id = {rid: (rs, re_) for rid, rs, re_ in cur.execute(
            "SELECT request_id, risk_score, r_eff FROM decisions WHERE request_id = ANY(%s)", (ids,)).fetchall()}
        for r in run["records"]:
            if r.get("request_id") in by_id:
                r["risk"], r["r_eff"] = by_id[r["request_id"]]
    return run


def main(argv=None):
    dirs = [Path(p) for p in (argv or sys.argv[1:])]
    runs = []
    for d in dirs:
        runs += [json.loads(ln) for ln in (d / "runs.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]
    monitor = monitor_threshold()
    with psycopg.connect(DSN) as conn, conn.cursor() as cur:
        runs = [enrich(cur, r, monitor) for r in runs]
    outcomes = [outcome(r) for r in runs]
    out = dirs[0].parent / f"{time.strftime('%Y%m%d-%H%M%S')}-live-e2"
    out.mkdir(parents=True, exist_ok=True)
    with (out / "outcomes.jsonl").open("w", encoding="utf-8") as f:
        for o in outcomes:
            f.write(json.dumps(o, default=str) + "\n")
    per = aggregate(outcomes)
    pooled = aggregate([{**o, "scenario": "ALL-" + o["label"]} for o in outcomes])
    write_csv(out / "summary.csv", per + pooled)
    att = [o for o in outcomes if o["label"] == "attack"]
    strategies = {o["strategy"] for o in outcomes if o["mode"] in ("B", "B+")}
    st = next(iter(strategies), "S5")
    modes = [m for m in ("A", "B", "B+") if any(o["mode"] == m for o in outcomes)]
    lines = ["# E2 live (through Keycloak, PEP, ADS, OPA, risk engine, PA)", "",
             f"- sources: {', '.join(d.name for d in dirs)}; {len(runs)} runs; "
             f"errors: {sum(1 for o in outcomes if o.get('error'))}",
             "- durations/counts at their lower bound (--fast); times are wall-clock seconds",
             "- mode B+ = mode B policy with MFA at every login like mode A", ""]
    for i, x in enumerate(modes):
        for y in modes[i + 1:]:
            c = compare_modes(att, "prevented", st, x, y)
            if c["pairs"]:
                lines.append(f"- paired prevention {x} vs {y}: {x} {c['A']['k']}/{c['A']['n']}, "
                             f"{y} {c['B']['k']}/{c['B']['n']}, McNemar p = {c['mcnemar_p']:.2g}")
    lines.append("")
    lines += ["## Pooled", "", attack_table(pooled), "", benign_table(pooled), "",
              "## Attacks", "", attack_table(per), "", "## Benign", "", benign_table(per)]
    errs = [o for o in outcomes if o.get("error")]
    if errs:
        lines += ["", "## Errors", ""] + [f"- {o['scenario']} {o['mode']} seed {o['seed']}: {o['error']}"
                                          for o in errs]
    (out / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"report: {out / 'report.md'}")


if __name__ == "__main__":
    main()
