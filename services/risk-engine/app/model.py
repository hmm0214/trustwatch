"""TrustWatch risk model (pure, deterministic, explainable).

Design hypothesis of this thesis, NOT a NIST formula. All weights, points,
thresholds and alpha live in RiskConfig so experiments can sweep them.

  R_g   = min(100, sum of points of rules fired in group g)   g in I,D,S,N,T
  R_raw = sum_g w_g * R_g                             ("weighted")
        | max(sum_g w_g * R_g, beta * max_g R_g)      ("weighted_max")
  R_t   = alpha * R_raw + (1 - alpha) * R_{t-1}       (EWMA smoothing;
          "asymmetric" variant: R_t = R_raw when R_raw >= R_{t-1})
  R_t   = 100 if a critical override fires (no smoothing)

Resource sensitivity is applied by the policy (OPA), not here:
  R_eff = min(100, R_t + k * S)
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Literal

GROUPS = ("identity", "device", "session", "network", "temporal")
Heartbeat = Literal["FRESH", "STALE", "MISSING", "NONE"]
Zone = Literal["TRUSTED", "REMOTE", "UNTRUSTED", "UNKNOWN"]


@dataclass
class Signals:
    """Snapshot of PIP data for one session at one instant."""
    # identity
    loa: int = 1
    failed_logins_10m: int = 0
    # device
    device_registered: bool = True
    device_managed: bool = True
    device_compliant: bool = True
    heartbeat: Heartbeat = "FRESH"
    heartbeat_age_s: float = 0.0           # informational (policy input), not scored
    device_mismatch: bool = False          # request device != device bound to session
    # session
    concurrent_contexts: int = 1           # distinct (device, ip) pairs in window
    ua_changed: bool = False
    req_rate_10s: float = 0.0
    deny_burst_60s: int = 0                # 403/404 responses in last 60 s
    # network
    zone: Zone = "TRUSTED"
    ip_changed: bool = False
    zone_downgraded: bool = False          # moved to a less trusted zone in-session
    concurrent_ips: int = 1
    # temporal
    auth_age_s: float = 0.0
    session_age_s: float = 0.0
    off_hours: bool = False
    # hard facts
    sid_revoked: bool = False


@dataclass
class RiskConfig:
    weights: dict[str, float] = field(default_factory=lambda: {
        "identity": 0.20, "device": 0.25, "session": 0.30, "network": 0.15, "temporal": 0.10})
    aggregation: Literal["weighted", "weighted_max"] = "weighted_max"
    beta: float = 0.8
    alpha: float = 0.6
    # symmetric = plain EWMA (the formula in the thesis outline); asymmetric = fast rise, slow decay
    # Default asymmetric: symmetric EWMA was found to damp a stolen-session jump
    # (raw 48 -> 28.8) below the step-up band; kept as an E3 variant.
    smoothing: Literal["symmetric", "asymmetric"] = "asymmetric"
    points: dict[str, float] = field(default_factory=lambda: {
        # identity
        "I.loa_below_2": 15, "I.failed_login_1": 15, "I.failed_login_3": 45, "I.failed_login_10": 70,
        # device
        "D.unregistered": 50, "D.unmanaged": 40, "D.noncompliant": 40,
        "D.heartbeat_stale": 15, "D.heartbeat_missing": 45, "D.mismatch": 60,
        # session
        "S.concurrent": 60, "S.ua_changed": 25, "S.high_velocity": 30, "S.deny_burst": 35,
        # network
        "N.zone_remote": 10, "N.zone_untrusted": 35, "N.zone_unknown": 35,
        "N.ip_changed": 15, "N.zone_downgraded": 10, "N.concurrent_ips": 50,
        # temporal
        "T.auth_age_1h": 10, "T.auth_age_8h": 40, "T.session_age_10h": 30, "T.off_hours": 20,
    })
    velocity_threshold: float = 25.0       # requests / 10 s
    deny_burst_threshold: int = 5
    overrides_enabled: bool = True
    # ablation (RQ2): rules of these groups fire no points; critical overrides are
    # controlled separately by overrides_enabled
    disabled_groups: list[str] = field(default_factory=list)


@dataclass
class Contribution:
    rule: str
    group: str
    value: object
    points: float


@dataclass
class RiskResult:
    score: float                 # R_t, smoothed (or 100 on override)
    raw: float                   # R_raw before smoothing
    groups: dict[str, float]
    contributions: list[Contribution]
    override: str | None = None

    def to_dict(self) -> dict:
        d = asdict(self)
        d["score"] = round(self.score, 2)
        d["raw"] = round(self.raw, 2)
        return d

    def explain(self) -> str:
        if self.override:
            return f"risk=100 (critical override: {self.override})"
        top = sorted(self.contributions, key=lambda c: -c.points)[:4]
        parts = ", ".join(f"{c.rule}=+{c.points:g}" for c in top) or "no risk signals"
        return f"risk={self.score:.1f} (raw {self.raw:.1f}; {parts})"


def _fire(cfg: RiskConfig, rule: str, value: object) -> Contribution:
    group = {"I": "identity", "D": "device", "S": "session", "N": "network", "T": "temporal"}[rule[0]]
    return Contribution(rule, group, value, float(cfg.points[rule]))


def evaluate_rules(s: Signals, cfg: RiskConfig) -> list[Contribution]:
    c: list[Contribution] = []
    f = lambda rule, value: c.append(_fire(cfg, rule, value))  # noqa: E731

    # Identity
    if s.loa < 2:
        f("I.loa_below_2", s.loa)
    if s.failed_logins_10m >= 10:
        f("I.failed_login_10", s.failed_logins_10m)
    elif s.failed_logins_10m >= 3:
        f("I.failed_login_3", s.failed_logins_10m)
    elif s.failed_logins_10m >= 1:
        f("I.failed_login_1", s.failed_logins_10m)

    # Device — missing data is NOT treated as proof of attack (bounded points)
    if not s.device_registered:
        f("D.unregistered", False)
    else:
        if not s.device_managed:
            f("D.unmanaged", False)
        if not s.device_compliant:
            f("D.noncompliant", False)
        if s.heartbeat == "STALE":
            f("D.heartbeat_stale", s.heartbeat)
        elif s.heartbeat == "MISSING":
            f("D.heartbeat_missing", s.heartbeat)
    if s.device_mismatch:
        f("D.mismatch", True)

    # Session
    if s.concurrent_contexts >= 2:
        f("S.concurrent", s.concurrent_contexts)
    if s.ua_changed:
        f("S.ua_changed", True)
    if s.req_rate_10s > cfg.velocity_threshold:
        f("S.high_velocity", s.req_rate_10s)
    if s.deny_burst_60s >= cfg.deny_burst_threshold:
        f("S.deny_burst", s.deny_burst_60s)

    # Network
    zone_rule = {"REMOTE": "N.zone_remote", "UNTRUSTED": "N.zone_untrusted", "UNKNOWN": "N.zone_unknown"}
    if s.zone in zone_rule:
        f(zone_rule[s.zone], s.zone)
    if s.ip_changed:
        f("N.ip_changed", True)
    if s.zone_downgraded:
        f("N.zone_downgraded", True)
    if s.concurrent_ips >= 2:
        f("N.concurrent_ips", s.concurrent_ips)

    # Temporal
    if s.auth_age_s >= 8 * 3600:
        f("T.auth_age_8h", round(s.auth_age_s))
    elif s.auth_age_s >= 3600:
        f("T.auth_age_1h", round(s.auth_age_s))
    if s.session_age_s >= 10 * 3600:
        f("T.session_age_10h", round(s.session_age_s))
    if s.off_hours:
        f("T.off_hours", True)
    return c


def critical_override(s: Signals) -> str | None:
    if s.sid_revoked:
        return "session_revoked"
    # same session used from two contexts AND they are different devices/IPs at once
    if s.concurrent_contexts >= 2 and (s.device_mismatch or s.concurrent_ips >= 2):
        return "token_replay_confirmed"
    return None


def aggregate(groups: dict[str, float], cfg: RiskConfig) -> float:
    weighted = sum(cfg.weights.get(g, 0.0) * v for g, v in groups.items())
    if cfg.aggregation == "weighted_max":
        return min(100.0, max(weighted, cfg.beta * max(groups.values(), default=0.0)))
    return min(100.0, weighted)


def score(s: Signals, cfg: RiskConfig, prev: float | None = None) -> RiskResult:
    contributions = [c for c in evaluate_rules(s, cfg) if c.group not in cfg.disabled_groups]
    groups = {g: 0.0 for g in GROUPS}
    for c in contributions:
        groups[c.group] += c.points
    groups = {g: min(100.0, v) for g, v in groups.items()}
    raw = aggregate(groups, cfg)

    ov = critical_override(s) if cfg.overrides_enabled else None
    if ov:
        return RiskResult(100.0, raw, groups, contributions, ov)
    if prev is None:
        smoothed = raw
    elif cfg.smoothing == "asymmetric" and raw >= prev:
        smoothed = raw                      # rise immediately, decay slowly
    else:
        smoothed = cfg.alpha * raw + (1 - cfg.alpha) * prev
    return RiskResult(smoothed, raw, groups, contributions, None)
