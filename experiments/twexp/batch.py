"""Parallel batch execution of logic-level runs.

Each worker process owns one OPA server, so policy data (thresholds) can be
changed per task without affecting other workers. Tasks are plain dicts so
they pickle cleanly on Windows (spawn start method).

task = {"scenario": "A2", "mode": "B", "strategy": "S5", "seed": 3,
        "config": "default",                 # label carried into the outcome
        "thresholds": {...} | None,          # OPA data.trustwatch.policy.thresholds
        "risk": {...} | None,                # RiskConfig overrides (weights, alpha, ...)
        "keep_trace": False}                 # keep full records in the result
"""
from __future__ import annotations

import json
import multiprocessing as mp
import os
import sys
import time
from pathlib import Path
from typing import Callable, Iterable

ROOT = Path(__file__).resolve().parents[2]

_W: dict = {}


def _init_worker():
    sys.path.insert(0, str(ROOT / "experiments"))
    from twexp.scenario import load_all
    from twexp.sim import OpaServer, thresholds_from_opa
    _W["opa"] = OpaServer()
    # pool workers leave via os._exit (no atexit); Finalize still runs on a clean
    # close()/join(), so the OPA child process is not orphaned
    from multiprocessing.util import Finalize
    Finalize(None, _W["opa"].stop, exitpriority=10)
    _W["scenarios"] = {s.id: s for s in load_all()}
    _W["default_thr"] = thresholds_from_opa(_W["opa"])
    _W["cur_thr"] = dict(_W["default_thr"])
    _W["default_policy"] = _W["opa"].c.get("/v1/data/trustwatch/policy").json()["result"]
    _W["cur_policy"] = {}                 # policy keys currently overridden in this worker


def _run_task(task: dict) -> dict:
    from twexp.metrics import outcome
    from twexp.sim import run_one
    opa = _W["opa"]
    thr = task.get("thresholds") or _W["default_thr"]
    if thr != _W["cur_thr"]:
        opa.put_policy_data("thresholds", thr)
        _W["cur_thr"] = dict(thr)
    want = task.get("policy") or {}       # other policy data, e.g. {"heartbeat_missing_action": "step_up"}
    if want != _W["cur_policy"]:
        for k in set(want) | set(_W["cur_policy"]):
            opa.put_policy_data(k, want.get(k, _W["default_policy"].get(k)))
        _W["cur_policy"] = dict(want)
    res = run_one(opa, _W["scenarios"][task["scenario"]], mode=task["mode"], strategy=task.get("strategy", "S5"),
                  seed=task["seed"], thresholds=thr, risk_overrides=task.get("risk"),
                  params_override=task.get("params_override"), telemetry_overrides=task.get("telemetry"))
    d = res.to_dict()
    o = outcome(d)
    o["config"] = task.get("config", "default")
    for k in ("params",):
        o[k] = d[k]
    if task.get("keep_trace"):
        o["trace"] = {k: d[k] for k in ("records", "actions", "flags", "t_start", "t_attack", "attack_sid")}
    return o


def _shutdown_worker(_):
    if "opa" in _W:
        _W["opa"].stop()
        del _W["opa"]
    return True


def run_tasks(tasks: list[dict], workers: int | None = None,
              progress: Callable[[int, int], None] | None = None) -> list[dict]:
    workers = workers or max(1, min(8, (os.cpu_count() or 2) // 2))
    out: list[dict] = []
    if workers == 1:
        _init_worker()
        try:
            for i, t in enumerate(tasks, 1):
                out.append(_run_task(t))
                if progress:
                    progress(i, len(tasks))
        finally:
            _shutdown_worker(None)
        return out
    ctx = mp.get_context("spawn")
    pool = ctx.Pool(workers, initializer=_init_worker)
    try:
        for i, o in enumerate(pool.imap_unordered(_run_task, tasks, chunksize=4), 1):
            out.append(o)
            if progress:
                progress(i, len(tasks))
        pool.close()
    except BaseException:
        pool.terminate()
        raise
    finally:
        pool.join()
    return out


def printer(prefix: str = "") -> Callable[[int, int], None]:
    t0 = time.time()
    last = [0.0]

    def p(i, n):
        now = time.time()
        if now - last[0] > 5 or i == n:
            last[0] = now
            eta = (now - t0) / i * (n - i)
            print(f"{prefix}{i}/{n} runs, {now - t0:.0f}s elapsed, ~{eta:.0f}s left", flush=True)
    return p


def write_jsonl(path: Path, rows: Iterable[dict]) -> None:
    with path.open("w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False, default=str) + "\n")


def new_run_dir(name: str) -> Path:
    d = ROOT / "experiments" / "runs" / f"{time.strftime('%Y%m%d-%H%M%S')}-{name}"
    d.mkdir(parents=True, exist_ok=True)
    return d
