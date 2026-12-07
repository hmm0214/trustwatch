"""Tables for experiment reports (Markdown for the thesis draft, CSV for analysis)."""
from __future__ import annotations

import csv
import math
from pathlib import Path


def _pct(r: dict | None) -> str:
    if not r or not r.get("n"):
        return "–"
    return f"{r['p']:.0%} [{r['lo']:.0%}–{r['hi']:.0%}] ({r['k']}/{r['n']})"


def _t(r: dict | None) -> str:
    if not r or not r.get("n"):
        return "–"
    return f"{r['median']:.1f} [{r['lo']:.1f}–{r['hi']:.1f}]"


def _num(x, nd=1) -> str:
    return "–" if x is None or (isinstance(x, float) and math.isnan(x)) else f"{x:.{nd}f}"


def md_table(headers: list[str], rows: list[list]) -> str:
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    out += ["| " + " | ".join(str(c) for c in r) + " |" for r in rows]
    return "\n".join(out)


def attack_table(rows: list[dict], key_cols=("scenario", "mode", "strategy")) -> str:
    rows = [r for r in rows if "ADR" in r]
    return md_table(list(key_cols) + ["runs", "ADR (Wilson 95%)", "Prevention@PEP", "MTTD s (median, CI)",
                                      "MTTE s (median, CI)", "leaked/run", "evals/min"],
                    [[r[k] for k in key_cols] + [r["runs"], _pct(r["ADR"]), _pct(r["Prevention"]), _t(r["MTTD"]),
                                                 _t(r["MTTE"]), _num(r["leaked_mean"], 2),
                                                 _num(r["evals_per_min"])] for r in rows])


def benign_table(rows: list[dict], key_cols=("scenario", "mode", "strategy")) -> str:
    rows = [r for r in rows if "FPR" in r]
    return md_table(list(key_cols) + ["runs", "FPR (disruptive)", "False alarm (≥ monitor)", "MFA prompts/100 (login+step-up)", "step-ups/100",
                                      "risk step-ups/100", "evals/min"],
                    [[r[k] for k in key_cols] + [r["runs"], _pct(r["FPR"]), _pct(r["FalseAlarm"]),
                                                 _num(r["MFA_per100"]), _num(r["StepUp_per100"]), _num(r["RiskStepUp_per100"]),
                                                 _num(r["evals_per_min"])] for r in rows])


def flatten(row: dict) -> dict:
    flat = {}
    for k, v in row.items():
        if isinstance(v, dict):
            for kk, vv in v.items():
                flat[f"{k}.{kk}"] = vv
        else:
            flat[k] = v
    return flat


def write_csv(path: Path, rows: list[dict]) -> None:
    flat = [flatten(r) for r in rows]
    cols: list[str] = []
    for r in flat:
        cols += [c for c in r if c not in cols]
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        for r in flat:
            w.writerow({k: (";".join(map(str, v)) if isinstance(v, list) else v) for k, v in r.items()})
