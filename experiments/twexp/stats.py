"""Small, dependency-free statistics used by the experiment reports.

- wilson(k, n)             : Wilson score interval for a proportion (ADR, FPR, ...)
- fisher_exact(a, b, c, d) : two-sided Fisher exact test on a 2x2 table (mode A vs mode B, unpaired)
- mcnemar_exact(b, c)      : exact McNemar test on discordant pairs (A vs B on the same seeds, paired)
- bootstrap_ci(xs, stat)   : percentile bootstrap CI (latency, MTTD, MTTE)
- percentile(xs, q)        : linear-interpolated percentile (p50/p95/p99)

Formulas follow Agresti & Coull (1998), Agresti "Categorical Data Analysis" (3rd ed.).
"""
from __future__ import annotations

import math
import random
from typing import Callable, Sequence


def wilson(k: int, n: int, z: float = 1.959964) -> tuple[float, float, float]:
    """Point estimate and Wilson 95% interval. n == 0 -> (nan, 0, 1)."""
    if n == 0:
        return float("nan"), 0.0, 1.0
    p = k / n
    den = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / den
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return p, max(0.0, centre - half), min(1.0, centre + half)


def _hypergeom_pmf(x: int, row1: int, col1: int, n: int) -> float:
    return math.comb(col1, x) * math.comb(n - col1, row1 - x) / math.comb(n, row1)


def fisher_exact(a: int, b: int, c: int, d: int) -> float:
    """Two-sided p-value for [[a, b], [c, d]] (sum of tables no more likely than observed)."""
    row1, col1, n = a + b, a + c, a + b + c + d
    if n == 0:
        return 1.0
    lo, hi = max(0, row1 + col1 - n), min(row1, col1)
    p_obs = _hypergeom_pmf(a, row1, col1, n)
    eps = 1e-12 * p_obs
    return min(1.0, sum(p for x in range(lo, hi + 1)
                        if (p := _hypergeom_pmf(x, row1, col1, n)) <= p_obs + eps))


def mcnemar_exact(b: int, c: int) -> float:
    """Exact (binomial) two-sided McNemar p-value. b = A-only successes, c = B-only."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    tail = sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n
    return min(1.0, 2 * tail)


def percentile(xs: Sequence[float], q: float) -> float:
    if not xs:
        return float("nan")
    s = sorted(xs)
    pos = (len(s) - 1) * q / 100
    lo = math.floor(pos)
    hi = math.ceil(pos)
    return s[lo] + (s[hi] - s[lo]) * (pos - lo)


def mean(xs: Sequence[float]) -> float:
    return sum(xs) / len(xs) if xs else float("nan")


def bootstrap_ci(xs: Sequence[float], stat: Callable[[Sequence[float]], float] = mean,
                 n_boot: int = 2000, level: float = 0.95, seed: int = 7) -> tuple[float, float, float]:
    """(statistic, lower, upper) by percentile bootstrap. Deterministic for a given seed."""
    if not xs:
        return float("nan"), float("nan"), float("nan")
    rng = random.Random(seed)
    n = len(xs)
    boots = sorted(stat([xs[rng.randrange(n)] for _ in range(n)]) for _ in range(n_boot))
    a = (1 - level) / 2 * 100
    return stat(xs), percentile(boots, a), percentile(boots, 100 - a)


def fmt_rate(k: int, n: int) -> str:
    p, lo, hi = wilson(k, n)
    if n == 0:
        return "n/a"
    return f"{k}/{n} = {p:.1%} [{lo:.1%}, {hi:.1%}]"
