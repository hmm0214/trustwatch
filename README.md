# TrustWatch

Research prototype of a **Zero Trust secure access system with risk-based continuous authentication** for Web/API resources (graduation thesis, HCMUS FIT, 2026–2027).

A successful login is not unlimited trust. TrustWatch keeps re-evaluating an authenticated session from identity, device, session and network signals. It changes the access decision in mid-session (ALLOW → STEP-UP MFA → RESTRICT → REVOKE) and proves at the enforcement point that the new decision is applied.

## Architecture (NIST SP 800-207 mapping)

| NIST ZTA role | Component |
|---|---|
| Identity provider / PIP-identity | Keycloak (OIDC, TOTP MFA, LoA via ACR) |
| Policy Enforcement Point | Nginx `auth_request` gateway (`deploy/nginx`) |
| Policy Engine | Risk Engine (scores) + OPA (decides) |
| Policy Administrator | Access Decision Service (`services/ads`) + Session Controller |
| PIPs | device service + agent, network zone, session telemetry |
| Enterprise resource | `services/demo-app` (4 sensitivity levels) |

There are two modes on the same stack: **A**, the baseline (login + MFA + RBAC, allow until token expiry), and **B**, continuous risk-based re-evaluation.

## Quick start (Ubuntu VM with Docker Engine)

```bash
make up          # build and start the stack, waits for health checks
make test        # OPA unit tests + end-to-end E1 tests from the TRUSTED zone
make audit       # follow ADS decisions and PEP access logs
make reset       # wipe all state and rebuild from scratch
```

From the host, add `<VM-IP> app.tw.lab kc.tw.lab` to the hosts file to use a browser.

Lab users (lab-only credentials) are listed in `clients/twlib/twlib/lab_users.py`.

## Repository layout

```
deploy/      keycloak realm, nginx PEP, OPA policies + data
services/    ads, demo-app (risk-engine, session-controller, device-service come next)
clients/     twlib (headless OIDC login), simulator, device agent, load tests
tests/       end-to-end tests run inside the lab network
experiments/ experiment configs, raw runs (git-ignored), analysis notebooks
docs/        design documents (Vietnamese)
```

## Status

- [x] Week 1: baseline: OIDC + TOTP, PEP, ADS, OPA RBAC, audit logs, E1 tests
- [ ] Device/network/session signals, Session Controller (REVOKE with deny-list)
- [ ] Risk Engine, adaptive policy (STEP-UP / RESTRICT / REVOKE)
- [ ] Re-evaluation strategies S1–S5, attack and benign scenarios
- [ ] Experiments E1–E4, Grafana dashboard
