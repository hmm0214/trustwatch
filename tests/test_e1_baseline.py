"""E1 (part 1) — policy correctness and PEP enforcement for mode A (baseline).

Each case checks the verdict at the PEP (HTTP status + X-TW-Decision header),
not only the decision log.
"""
import base64
import json

import httpx
import jwt
import pytest

PATHS = {
    "public": "/api/public/info",
    "internal": "/api/internal/docs",
    "sensitive": "/api/sensitive/payroll",
    "admin": "/api/admin/users",
}

# expected verdict per (user, resource) — RBAC matrix from data.json
MATRIX = {
    "alice": {"public": 200, "internal": 200, "sensitive": 403, "admin": 403},
    "bob":   {"public": 200, "internal": 200, "sensitive": 200, "admin": 403},
    "carol": {"public": 200, "internal": 200, "sensitive": 403, "admin": 200},
}


@pytest.mark.parametrize("user", MATRIX)
@pytest.mark.parametrize("resource", PATHS)
def test_rbac_matrix(user, resource, tokens, http, app_url):
    r = http.get(app_url + PATHS[resource],
                 headers={"Authorization": f"Bearer {tokens[user].access_token}"})
    expected = MATRIX[user][resource]
    assert r.status_code == expected, r.text
    assert r.headers["x-tw-decision"] == ("ALLOW" if expected == 200 else "DENY")
    if expected == 200:
        assert r.json()["resource"] == resource
        assert r.json()["user"].startswith(user + ";")


def test_mfa_token_has_roles_and_sid(tokens):
    claims = jwt.decode(tokens["alice"].access_token, options={"verify_signature": False})
    assert "employee" in claims["realm_access"]["roles"]
    assert claims.get("sid") or claims.get("session_state")
    assert "trustwatch-api" in (claims["aud"] if isinstance(claims["aud"], list) else [claims["aud"]])


def test_anonymous_public_allowed(http, app_url):
    assert http.get(app_url + PATHS["public"]).status_code == 200


def test_anonymous_protected_requires_login(http, app_url):
    r = http.get(app_url + PATHS["internal"])
    assert r.status_code == 401
    assert "authn:required" in r.headers["x-tw-reasons"]


def test_tampered_token_rejected(tokens, http, app_url):
    head, payload, sig = tokens["alice"].access_token.split(".")
    claims = json.loads(base64.urlsafe_b64decode(payload + "==="))
    claims["realm_access"]["roles"].append("admin")
    forged = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
    r = http.get(app_url + PATHS["admin"], headers={"Authorization": f"Bearer {head}.{forged}.{sig}"})
    assert r.status_code == 401
    assert "token_invalid" in r.headers["x-tw-reasons"]


def test_client_cannot_spoof_identity_header(http, app_url):
    r = http.get(app_url + PATHS["admin"], headers={"X-TW-User": "carol;roles=admin"})
    assert r.status_code == 401


def test_unknown_path_denied(tokens, http, app_url):
    r = http.get(app_url + "/api/secret-backdoor",
                 headers={"Authorization": f"Bearer {tokens['carol'].access_token}"})
    assert r.status_code == 403
    assert "resource:unknown" in r.headers["x-tw-reasons"]


@pytest.mark.parametrize("uri", ["/api/public/../admin/users", "/api/public/%2e%2e/admin/users",
                                 "/api/public%2F..%2Fadmin/users"])
def test_path_tricks_blocked(uri, tokens, http, app_url):
    r = httpx.get(app_url + uri, headers={"Authorization": f"Bearer {tokens['alice'].access_token}"})
    assert r.status_code in (400, 403, 404)
    assert r.status_code != 200


def test_resource_not_reachable_bypassing_pep():
    """The demo app sits on an internal network only: no route from client zones."""
    with pytest.raises(httpx.HTTPError):
        httpx.get("http://demo-app:8000/api/admin/users", timeout=3.0)
