"""RQ3 live cost report for a perf run (scripts/perf.sh), run in the `analyst` container.

  client latency   time to the PEP response measured in the tester (includes the Python client)
  PEP request_time Nginx $request_time: whole request at the PEP, incl. auth_request and upstream
  ADS total/opa/risk  time inside the ADS for the authorization subrequest
  evaluations/min  risk_updates rows (all triggers) in the window / minutes
  CPU, RAM         docker stats samples in the window, mean per container (CPU % of one core)

    docker compose run --rm analyst python experiments/twexp/perf_report.py experiments/runs/<ts>-perf
"""
from __future__ import annotations

import json
import os
import re
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

import psycopg

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "experiments"))

from twexp.report import md_table  # noqa: E402
from twexp.stats import bootstrap_ci, percentile  # noqa: E402

DSN = os.getenv("TW_PG_AUDIT_DSN", "postgresql://keycloak:tw-lab-pg@postgres:5432/trustwatch")
CONTAINERS = ("pep", "ads", "risk-engine", "session-controller", "opa", "redis", "keycloak", "postgres",
              "device-service", "audit-collector")
_UNITS = {"B": 1, "KiB": 1024, "MiB": 1024 ** 2, "GiB": 1024 ** 3, "kB": 1e3, "MB": 1e6, "GB": 1e9}


def _mem_mib(s: str) -> float:
    m = re.match(r"([\d.]+)\s*([A-Za-z]+)", s.split("/")[0].strip())
    return float(m.group(1)) * _UNITS.get(m.group(2), 1) / 1024 ** 2 if m else float("nan")


def _p(xs, q):
    return percentile(xs, q) if xs else float("nan")


def _p95_ci(xs):
    if len(xs) < 20:
        return "–"
    _, lo, hi = bootstrap_ci(xs, lambda v: percentile(v, 95), n_boot=500)
    return f"[{lo:.1f}, {hi:.1f}]"


def main(argv=None):
    d = Path((argv or sys.argv[1:])[0])
    reqs = [json.loads(x) for x in (d / "requests.jsonl").read_text(encoding="utf-8").splitlines() if x.strip()]
    wins = [json.loads(x) for x in (d / "windows.jsonl").read_text(encoding="utf-8").splitlines() if x.strip()]
    stats = [json.loads(x) for x in (d / "stats.jsonl").read_text(encoding="utf-8").splitlines() if x.strip()] \
        if (d / "stats.jsonl").exists() else []
    order = list(dict.fromkeys((w["label"], w["rate"]) for w in wins))
    by = defaultdict(list)
    for r in reqs:
        by[(r["label"], r["rate"])].append(r)

    lat_rows, ads_rows, cpu_rows, mem_rows = [], [], [], []
    with psycopg.connect(DSN) as conn, conn.cursor() as cur:
        for key in order:
            label, rate = key
            w = next(x for x in wins if (x["label"], x["rate"]) == key)
            rs = by[key]
            ok = [r for r in rs if r["status"] == 200]
            lat = [r["lat_ms"] for r in ok]
            dur = w["t_end"] - w["t_start"]
            lat_rows.append([label, rate, len(rs), f"{len(rs) / dur:.1f}", len(rs) - len(ok),
                             f"{_p(lat, 50):.1f}", f"{_p(lat, 95):.1f}", _p95_ci(lat), f"{_p(lat, 99):.1f}"])
            ids = [r["request_id"] for r in rs if r.get("request_id")]
            rows = cur.execute("SELECT d.total_ms, d.opa_ms, d.risk_ms, p.request_time, p.authz_time "
                               "FROM decisions d LEFT JOIN pep_access p ON p.request_id = d.request_id "
                               "WHERE d.request_id = ANY(%s)", (ids,)).fetchall() if ids else []
            tot = [x[0] for x in rows if x[0] is not None]
            opa = [x[1] for x in rows if x[1] is not None]
            risk = [x[2] for x in rows if x[2] is not None]
            pep = [x[3] * 1000 for x in rows if x[3] is not None]
            lo = datetime.fromtimestamp(w["t_start"], tz=timezone.utc)
            hi = datetime.fromtimestamp(w["t_end"], tz=timezone.utc)
            evals = cur.execute("SELECT count(*) FROM risk_updates WHERE ts BETWEEN %s AND %s", (lo, hi)).fetchone()[0]
            ads_rows.append([label, rate, f"{len(rows)}/{len(ids)}", f"{_p(pep, 50):.1f}", f"{_p(pep, 95):.1f}",
                             f"{_p(pep, 99):.1f}", f"{_p(tot, 50):.1f}", f"{_p(tot, 95):.1f}", f"{_p(tot, 99):.1f}",
                             f"{_p(opa, 95):.1f}", "–" if not risk else f"{_p(risk, 95):.1f}",
                             f"{60 * evals / dur:.0f}"])
            ss = [s for s in stats if s["label"] == label and s["rate"] == rate]
            cpu, mem = defaultdict(list), defaultdict(list)
            for s in ss:
                name = s.get("Name", "")
                for c in CONTAINERS:
                    if re.search(rf"-{re.escape(c)}-\d+$", name):
                        cpu[c].append(float(s["CPUPerc"].rstrip("%") or 0))
                        mem[c].append(_mem_mib(s["MemUsage"]))
            cpu_rows.append([label, rate, len({s["ts"] for s in ss})]
                            + [f"{sum(cpu[c]) / len(cpu[c]):.1f}" if cpu[c] else "–" for c in CONTAINERS])
            mem_rows.append([label, rate] + [f"{max(mem[c]):.0f}" if mem[c] else "–" for c in CONTAINERS])

    lines = ["# RQ3 live cost: latency and resources under load", "",
             f"- run `{d.name}`; open loop, 1 request/s per session, sessions = rate; "
             "TRUSTED zone, managed devices, mixed public/internal/sensitive",
             "- latencies in ms; a request counts in the latency columns only if it returned 200",
             "", "## Client-side latency (through the PEP)", "",
             md_table(["config", "rate (req/s)", "requests", "achieved req/s", "not 200", "p50", "p95",
                       "p95 95% CI", "p99"], lat_rows),
             "", "## Server-side latency and re-evaluation cost", "",
             md_table(["config", "rate", "joined", "PEP p50", "PEP p95", "PEP p99", "ADS p50", "ADS p95",
                       "ADS p99", "OPA p95", "risk p95", "evaluations/min"], ads_rows),
             "", "## CPU (% of one core, mean over the window)", "",
             md_table(["config", "rate", "samples"] + list(CONTAINERS), cpu_rows),
             "", "## Memory (MiB, max over the window)", "",
             md_table(["config", "rate"] + list(CONTAINERS), mem_rows)]
    (d / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"report: {d / 'report.md'}")


if __name__ == "__main__":
    main()
