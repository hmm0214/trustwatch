"""Redis key schema shared by ADS, risk-engine, session-controller, device-service.
Documented in docs/signals.md. All timestamps are float epoch seconds.
"""


def sess(sid: str) -> str:            # hash: user, sub, created, auth_time, acr, bound_device, first_ip, last_ip,
    return f"tw:sess:{sid}"            #       first_zone, last_zone, first_ua, last_ua, last_seen, status


def sess_ctx(sid: str) -> str:        # hash: "<device>|<ip>" -> "first_seen,last_seen"
    return f"tw:sess:{sid}:ctx"


def sess_req(sid: str) -> str:        # zset of request ids scored by time (velocity)
    return f"tw:sess:{sid}:req"


def sess_deny(sid: str) -> str:       # zset of denied request ids scored by time
    return f"tw:sess:{sid}:deny"


def login_fail(username: str) -> str:  # zset of failure ids scored by time
    return f"tw:user:{username}:loginfail"


def device(device_id: str) -> str:    # hash: managed, compliant, posture(json), last_heartbeat, registered_at
    return f"tw:dev:{device_id}"


def device_enroll(device_id: str) -> str:     # hash: owner, managed, secret (from registry)
    return f"tw:dev:{device_id}:enroll"


def device_sessions(device_id: str) -> str:   # set of sids bound to the device
    return f"tw:dev:{device_id}:sessions"


def revoked(sid: str) -> str:         # string with TTL = remaining token lifetime
    return f"tw:revoked:{sid}"


def restricted(sid: str) -> str:      # string with TTL; value = max sensitivity allowed
    return f"tw:restricted:{sid}"


def risk(sid: str) -> str:            # hash: score, raw, groups, contributions, override, ts, version
    return f"tw:risk:{sid}"


ACTIVE_SESSIONS = "tw:sessions:active"   # zset sid -> last_seen
EVENTS = "tw:events"                     # stream: type, sid, ts, detail(json)  (PIP -> risk-engine)
RISK_UPDATES = "tw:risk-updates"         # stream: sid, score, ts, trigger      (risk-engine -> PA)
ENFORCEMENT = "tw:enforcement"           # stream: sid, action, ts, reason      (PA audit)
CONFIG_RISK = "tw:config:risk"           # json RiskConfig overrides (hot-swappable for sweeps)
