"""Load generator for RQ3 (latency and resource cost), run in the `tester` container.

Open loop: `--rate` requests per second in total, spread over `rate` sessions that each
send one request per second (jittered). One request per second per session stays far
below the velocity rule (25 requests / 10 s), so mode B sees normal users and the
measured cost is the cost of re-evaluation, not of blocking.

Users and resources (all allowed for that user from the TRUSTED zone):
  alice, carol -> 80 % internal (sensitivity 1), 20 % public (0)
  bob          -> 50 % sensitive (2), 50 % internal (1)   (S5 evaluates sensitivity >= 2 per request)
Logins: mode A all LoA2 (gold); mode B alice/carol LoA1 (silver, ADR-1), bob LoA2 because
`sensitive` requires min_loa 2 (as after a completed step-up).

    docker compose run --rm -T tester python experiments/twexp/load.py --mode B --label S5 \
        --rate 20 --duration 60 --out experiments/runs/<dir>
Appends one JSON line per request to <out>/requests.jsonl.
"""
from __future__ import annotations

import argparse
import json
import random
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "experiments"))

from twexp.live import PATHS  # noqa: E402
from twlib import USERS, login  # noqa: E402
from twlib.device import Device  # noqa: E402
from twlib.net import ZoneClient  # noqa: E402

MIX = {"alice": [("internal", 0.8), ("public", 0.2)],
       "carol": [("internal", 0.8), ("public", 0.2)],
       "bob": [("sensitive", 0.5), ("internal", 0.5)]}


def pick(rng: random.Random, user: str) -> str:
    x, acc = rng.random(), 0.0
    for res, p in MIX[user]:
        acc += p
        if x < acc:
            return res
    return MIX[user][-1][0]


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", required=True, choices=["A", "B"])
    ap.add_argument("--label", required=True, help="config label, e.g. A, S1, S5")
    ap.add_argument("--rate", type=int, required=True, help="total requests per second (= sessions)")
    ap.add_argument("--duration", type=float, default=60.0)
    ap.add_argument("--warmup", type=float, default=5.0, help="seconds sent but not reported")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)

    names = ["alice", "bob", "carol"]
    devices = {u: Device.enrolled(f"dev-{u}-laptop") for u in names}
    for d in devices.values():
        d.heartbeat_once()
        d.start_agent()

    sessions = []
    t_login = time.time()
    for i in range(a.rate):
        u = names[i % 3]
        tok = login(USERS[u], acr="gold" if a.mode == "A" or u == "bob" else "silver")
        zc = ZoneClient("TRUSTED", token=tok.access_token, device=devices[u])
        sessions.append((u, zc))
    login_s = time.time() - t_login

    lock = threading.Lock()
    rows: list[dict] = []
    t0 = time.time() + 1.0
    t_end = t0 + a.warmup + a.duration

    def worker(idx: int, user: str, zc: ZoneClient):
        rng = random.Random(f"{a.seed}:{a.label}:{a.rate}:{idx}")
        nxt = t0 + rng.random()                       # spread the sessions over the first second
        while nxt < t_end:
            time.sleep(max(0.0, nxt - time.time()))
            res = pick(rng, user)
            ts = time.time()
            p0 = time.perf_counter()
            try:
                r = zc.get(PATHS[res])
                status, dec, rid = r.status_code, r.headers.get("x-tw-decision", ""), r.headers.get("x-tw-request-id")
            except Exception as e:                    # timeouts count as failures, not as latency
                status, dec, rid = 0, f"error:{type(e).__name__}", None
            lat = (time.perf_counter() - p0) * 1000
            if ts >= t0 + a.warmup:
                with lock:
                    rows.append({"label": a.label, "mode": a.mode, "rate": a.rate, "t": ts, "user": user,
                                 "resource": res, "lat_ms": round(lat, 3), "status": status, "decision": dec,
                                 "request_id": rid})
            nxt += 1.0 + rng.uniform(-0.1, 0.1)

    threads = [threading.Thread(target=worker, args=(i, u, zc), daemon=True) for i, (u, zc) in enumerate(sessions)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    for d in devices.values():
        d.stop_agent()
    for _, zc in sessions:
        zc.close()

    with (out / "requests.jsonl").open("a", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    with (out / "windows.jsonl").open("a", encoding="utf-8") as f:
        f.write(json.dumps({"label": a.label, "mode": a.mode, "rate": a.rate, "t_start": t0 + a.warmup,
                            "t_end": t_end, "sessions": len(sessions), "login_s": round(login_s, 1)}) + "\n")
    bad = sum(1 for r in rows if r["status"] != 200)
    print(f"{a.label} rate {a.rate}: {len(rows)} requests, {bad} not 200, "
          f"achieved {len(rows) / a.duration:.1f} req/s", flush=True)


if __name__ == "__main__":
    main()
