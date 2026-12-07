"""Keycloak LoA step-up (tw-browser-loa): LoA1 = password, LoA2 = password + OTP.

Mode B logs in at silver and steps up on demand (ADR-1). The step-up must stay
in the SAME SSO session (same sid), otherwise the ADS would lose the session's
history and binding at the very moment the risk is highest.
"""
import httpx
import jwt
import pytest

from twlib import BOB, login
from twlib.auth import LoginError


def claims(tok):
    return jwt.decode(tok.access_token, options={"verify_signature": False})


def test_silver_login_is_password_only():
    t = login(BOB, acr="silver")
    assert not t.otp_asked
    assert claims(t)["acr"] == "silver"


def test_gold_login_asks_otp():
    t = login(BOB, acr="gold")
    assert t.otp_asked
    assert claims(t)["acr"] == "gold"


def test_step_up_keeps_the_session():
    with httpx.Client(timeout=10.0, headers={"User-Agent": "TrustWatch-Test/1.0"}) as c:
        t1 = login(BOB, acr="silver", client=c)
        t2 = login(BOB, acr="gold", max_age=0, client=c)       # RFC 9470 challenge answered
        c1, c2 = claims(t1), claims(t2)
    assert not t1.otp_asked and t2.otp_asked
    assert c1["acr"] == "silver" and c2["acr"] == "gold"
    assert c1["sid"] == c2["sid"], "step-up must not start a new session"
    assert c2["auth_time"] >= c1["auth_time"]


def test_sso_reuse_at_same_level_needs_no_prompt():
    with httpx.Client(timeout=10.0, headers={"User-Agent": "TrustWatch-Test/1.0"}) as c:
        login(BOB, acr="silver", client=c)
        t = login(BOB, acr="silver", client=c)
    assert not t.otp_asked


def test_wrong_password_rejected():
    with pytest.raises(LoginError):
        login(BOB, acr="silver", password="definitely-wrong")
