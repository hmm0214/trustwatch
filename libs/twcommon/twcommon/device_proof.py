"""Device possession proof (lab stand-in for mTLS device certs / DPoP).

Each enrolled device holds a secret (kept by the device agent, never in the
browser token). Every request carries
    X-Device-Id:    <device id>
    X-Device-Proof: <unix ts>.<hex HMAC-SHA256(secret, "<ts>.<METHOD>.<path>")>
A stolen bearer token without the device secret cannot present a valid proof,
so the request is treated as coming from an unverified device.
"""
from __future__ import annotations

import hashlib
import hmac

MAX_SKEW_S = 30


def sign(secret: str, method: str, path: str, ts: int) -> str:
    mac = hmac.new(secret.encode(), f"{ts}.{method.upper()}.{path}".encode(), hashlib.sha256).hexdigest()
    return f"{ts}.{mac}"


def verify(secret: str | None, proof: str | None, method: str, path: str, now: float,
           max_skew: int = MAX_SKEW_S) -> bool:
    if not secret or not proof or "." not in proof:
        return False
    ts_s, _, mac = proof.partition(".")
    try:
        ts = int(ts_s)
    except ValueError:
        return False
    if abs(now - ts) > max_skew:
        return False
    expected = sign(secret, method, path, ts).partition(".")[2]
    return hmac.compare_digest(expected, mac)
