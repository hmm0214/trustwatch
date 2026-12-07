"""Headless OIDC login against Keycloak (Authorization Code + PKCE, password + TOTP).

Drives the real browser flow by submitting Keycloak's HTML forms, so the
simulator exercises the same login path a user would (events, LoA, MFA),
without needing a browser. Playwright is used only for demo recordings.
"""
from __future__ import annotations

import base64
import hashlib
import html
import os
import re
import secrets
import time
from dataclasses import dataclass, field
from urllib.parse import parse_qs, urljoin, urlsplit

import httpx
import pyotp

from .lab_users import LabUser

ISSUER = os.getenv("TW_ISSUER", "http://kc.tw.lab:8080/realms/trustwatch")
CLIENT_ID = os.getenv("TW_CLIENT_ID", "trustwatch-portal")
REDIRECT_URI = os.getenv("TW_REDIRECT_URI", "http://app.tw.lab/callback")
# mode A logs in at LoA2 (password + OTP) every time; mode B at LoA1 and steps up (ADR-1)
DEFAULT_ACR = os.getenv("TW_LOGIN_ACR", "gold")

_FORM_ACTION = re.compile(r'<form[^>]*id="(kc-form-login|kc-otp-login-form)"[^>]*action="([^"]+)"', re.S)
_FORM_ACTION_ANY = re.compile(r'<form[^>]*action="([^"]+)"', re.S)


class LoginError(RuntimeError):
    pass


@dataclass
class Tokens:
    access_token: str
    refresh_token: str | None
    id_token: str | None
    expires_at: float
    raw: dict = field(repr=False, default_factory=dict)
    otp_asked: bool = False


def totp_now(user: LabUser) -> str:
    # Keycloak stores the raw secret; authenticator apps see its base32 form.
    b32 = base64.b32encode(user.totp_secret.encode()).decode()
    return pyotp.TOTP(b32).now()


def _form_action(page: str) -> str:
    m = _FORM_ACTION.search(page) or _FORM_ACTION_ANY.search(page)
    if not m:
        raise LoginError("no login form found in Keycloak response")
    return html.unescape(m.groups()[-1])


def _code_from(location: str) -> str:
    q = parse_qs(urlsplit(location).query)
    if "error" in q:
        raise LoginError(f"authorization error: {q['error'][0]} {q.get('error_description', [''])[0]}")
    if "code" not in q:
        raise LoginError(f"no code in redirect: {location}")
    return q["code"][0]


def login(user: LabUser, *, password: str | None = None, acr: str | None = DEFAULT_ACR,
          max_age: int | None = None, client: httpx.Client | None = None,
          user_agent: str = "TrustWatch-Sim/1.0") -> Tokens:
    """Log in as `user`. Pass a wrong `password` to generate a LOGIN_ERROR event."""
    own = client is None
    c = client or httpx.Client(timeout=10.0, headers={"User-Agent": user_agent})
    try:
        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        params = {
            "client_id": CLIENT_ID, "response_type": "code", "scope": "openid",
            "redirect_uri": REDIRECT_URI, "state": secrets.token_urlsafe(16),
            "nonce": secrets.token_urlsafe(16),
            "code_challenge": challenge, "code_challenge_method": "S256",
        }
        if acr:
            params["acr_values"] = acr
        if max_age is not None:
            params["max_age"] = str(max_age)

        # follow Keycloak's pages: password form (LoA1), OTP form (LoA2), or straight
        # back to the redirect URI (SSO cookie already satisfies the requested level)
        r = c.get(f"{ISSUER}/protocol/openid-connect/auth", params=params, follow_redirects=False)
        otp_asked = password_asked = False
        for _ in range(6):
            if r.status_code in (302, 303):
                loc = urljoin(str(r.url), r.headers["location"])
                if loc.startswith(REDIRECT_URI):
                    break
                r = c.get(loc, follow_redirects=False)
                continue
            if r.status_code != 200:
                raise LoginError(f"login failed for {user.username} (HTTP {r.status_code})")
            if "kc-otp-login-form" in r.text:
                otp_asked = True
                r = c.post(_form_action(r.text), data={"otp": totp_now(user)}, follow_redirects=False)
            elif "kc-form-login" in r.text and not password_asked:
                password_asked = True
                r = c.post(_form_action(r.text), data={"username": user.username,
                                                        "password": password or user.password},
                           follow_redirects=False)
            else:
                raise LoginError(f"login failed for {user.username} (unexpected page / rejected credentials)")
        if r.status_code not in (302, 303):
            raise LoginError(f"login failed for {user.username} (HTTP {r.status_code})")
        location = urljoin(str(r.url), r.headers["location"])
        code = _code_from(location)

        t = c.post(f"{ISSUER}/protocol/openid-connect/token", data={
            "grant_type": "authorization_code", "client_id": CLIENT_ID, "code": code,
            "redirect_uri": REDIRECT_URI, "code_verifier": verifier,
        })
        t.raise_for_status()
        body = t.json()
        return Tokens(body["access_token"], body.get("refresh_token"), body.get("id_token"),
                      time.time() + body.get("expires_in", 300), body, otp_asked)
    finally:
        if own:
            c.close()


def failed_login(user: LabUser, attempts: int = 1, client: httpx.Client | None = None) -> int:
    """Submit wrong passwords; returns how many were rejected."""
    rejected = 0
    for i in range(attempts):
        try:
            login(user, password=f"wrong-{i}-{secrets.token_hex(3)}", client=client)
        except LoginError:
            rejected += 1
    return rejected
