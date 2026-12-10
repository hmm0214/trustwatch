"""Idempotent Keycloak setup for Level-of-Authentication step-up (runs as the one-shot `kc-init` service).

Creates and binds the browser flow `tw-browser-loa` (Keycloak "step-up" pattern):

  tw-browser-loa                         (top level)
    Cookie                               ALTERNATIVE  (SSO re-use, respects the requested LoA)
    tw-loa-forms                         ALTERNATIVE
      tw-loa1                            CONDITIONAL
        Condition - Level of Auth. = 1   REQUIRED     (max age 10 h)
        Username Password Form           REQUIRED
      tw-loa2                            CONDITIONAL
        Condition - Level of Auth. = 2   REQUIRED     (max age 0: a step-up always asks again)
        OTP Form                         REQUIRED

acr.loa.map on the realm: silver -> 1, gold -> 2.
  Mode A clients ask acr_values=gold at login (MFA every login, baseline).
  Mode B clients ask acr_values=silver (password only) and step up with
  acr_values=gold&max_age=0 when the PEP answers insufficient_user_authentication (RFC 9470).

Only the standard library is used so it runs in python:3.12-slim.
"""
from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

KC = os.getenv("KC_URL", "http://keycloak:8080").rstrip("/")
REALM = os.getenv("KC_REALM", "trustwatch")
FLOW = "tw-browser-loa"
LOA1_MAX_AGE = os.getenv("TW_LOA1_MAX_AGE", "36000")
LOA2_MAX_AGE = os.getenv("TW_LOA2_MAX_AGE", "0")


class Api:
    def __init__(self):
        self.token = None

    def login(self):
        data = urllib.parse.urlencode({"grant_type": "password", "client_id": "admin-cli",
                                       "username": os.environ["KC_ADMIN_USER"],
                                       "password": os.environ["KC_ADMIN_PASSWORD"]}).encode()
        with urllib.request.urlopen(f"{KC}/realms/master/protocol/openid-connect/token", data, timeout=10) as r:
            self.token = json.load(r)["access_token"]

    def call(self, method: str, path: str, body=None):
        req = urllib.request.Request(f"{KC}/admin/realms/{REALM}{path}", method=method,
                                     data=None if body is None else json.dumps(body).encode(),
                                     headers={"Authorization": f"Bearer {self.token}",
                                              "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                raw = r.read()
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"{method} {path}: HTTP {e.code} {e.read()[:300]!r}") from None


def executions(api: Api, flow: str) -> list[dict]:
    return api.call("GET", f"/authentication/flows/{urllib.parse.quote(flow)}/executions")


def find(api: Api, flow: str, **match) -> dict:
    for e in executions(api, flow):
        if all(e.get(k) == v for k, v in match.items()):
            return e
    raise LookupError(f"{match} not in {flow}")


def add_execution(api: Api, parent: str, provider: str) -> None:
    api.call("POST", f"/authentication/flows/{urllib.parse.quote(parent)}/executions/execution",
             {"provider": provider})


def add_subflow(api: Api, parent: str, alias: str) -> None:
    api.call("POST", f"/authentication/flows/{urllib.parse.quote(parent)}/executions/flow",
             {"alias": alias, "type": "basic-flow", "provider": "registration-page-form", "description": alias})


def set_requirement(api: Api, parent: str, ex: dict, requirement: str) -> None:
    ex = dict(ex, requirement=requirement)
    api.call("PUT", f"/authentication/flows/{urllib.parse.quote(parent)}/executions", ex)


def loa_condition(api: Api, sub: str, level: str, max_age: str) -> None:
    add_execution(api, sub, "conditional-level-of-authentication")
    cond = find(api, sub, providerId="conditional-level-of-authentication")
    set_requirement(api, sub, cond, "REQUIRED")
    api.call("POST", f"/authentication/executions/{cond['id']}/config",
             {"alias": f"{sub}-condition", "config": {"loa-condition-level": level, "loa-max-age": max_age}})


def build_flow(api: Api) -> None:
    api.call("POST", "/authentication/flows", {"alias": FLOW, "providerId": "basic-flow", "topLevel": True,
                                               "builtIn": False, "description": "TrustWatch LoA step-up"})
    add_execution(api, FLOW, "auth-cookie")
    set_requirement(api, FLOW, find(api, FLOW, providerId="auth-cookie"), "ALTERNATIVE")
    add_subflow(api, FLOW, "tw-loa-forms")
    set_requirement(api, FLOW, find(api, FLOW, displayName="tw-loa-forms"), "ALTERNATIVE")
    for sub, level, max_age, provider in (("tw-loa1", "1", LOA1_MAX_AGE, "auth-username-password-form"),
                                          ("tw-loa2", "2", LOA2_MAX_AGE, "auth-otp-form")):
        add_subflow(api, "tw-loa-forms", sub)
        set_requirement(api, "tw-loa-forms", find(api, "tw-loa-forms", displayName=sub), "CONDITIONAL")
        loa_condition(api, sub, level, max_age)
        add_execution(api, sub, provider)
        set_requirement(api, sub, find(api, sub, providerId=provider), "REQUIRED")


def main() -> int:
    api = Api()
    for _ in range(60):
        try:
            api.login()
            break
        except Exception as e:  # keycloak still starting
            print(f"waiting for keycloak ({e})", flush=True)
            time.sleep(2)
    else:
        return 1
    flows = {f["alias"] for f in api.call("GET", "/authentication/flows")}
    if FLOW in flows:
        print(f"flow {FLOW} exists")
    else:
        build_flow(api)
        print(f"flow {FLOW} created")
    realm = api.call("GET", "")
    attrs = realm.get("attributes") or {}
    changed = False
    if realm.get("browserFlow") != FLOW:
        realm["browserFlow"] = FLOW
        changed = True
    if attrs.get("acr.loa.map") != '{"silver":"1","gold":"2"}':
        attrs["acr.loa.map"] = '{"silver":"1","gold":"2"}'
        realm["attributes"] = attrs
        changed = True
    if changed:
        api.call("PUT", "", {"browserFlow": FLOW, "attributes": attrs})
        print(f"realm {REALM}: browserFlow={FLOW}, acr.loa.map set")
    for e in executions(api, FLOW):
        print(f"  {'  ' * e['level']}{e.get('displayName')}: {e['requirement']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
