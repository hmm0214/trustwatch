# TrustWatch

**Zero Trust access control with risk-based continuous authentication for web APIs.**

Logging in once, even with MFA, should not mean trusting a session until its token expires. TrustWatch re-evaluates every authenticated session from identity, device, session and network signals. When the risk changes, it changes the access decision mid-session: ALLOW → MONITOR → STEP-UP MFA → RESTRICT → REVOKE. The enforcement point applies that decision on the very next request.

This is a working research prototype built for a graduation thesis (Faculty of Information Technology, University of Science, VNU-HCM, 2026–2027). It ships with:

- a full stack of 11 services in Docker Compose;
- 21 attack and benign scenarios;
- an experiment harness that runs the same scenarios against a fast logic-level simulator and against the live system.

## Results at a glance

| Question | Finding | Evidence |
|---|---|---|
| **RQ1**: Does continuous authentication stop post-login attacks that login-time MFA misses? | Compared at the same login burden (MFA at every login in both), continuous evaluation (mode B+) prevented **90%** of attack runs at the gateway on the live system versus **20%** for login-time MFA alone (mode A): 45/50 vs 10/50, McNemar p = 5.8·10⁻¹¹, with **0/50** disrupted legitimate sessions in every mode. Stolen-token (A2) and token-replay (A3) attacks were stopped on the attacker's first request. Mode B adds risk-based step-up on top: the same 90% prevention with **26 instead of 110 MFA prompts** per 100 sessions. A stolen password used from the attacker's own machine (A9) is stopped in every mode; in mode B by an explicit rule (ADR-8), not by a score that only just reaches a band. | [`e2-live-abbplus`](experiments/results/e2-live-abbplus-20261209/report.md), [`e2-logic-abbplus`](experiments/results/e2-logic-abbplus-20261209/report.md) |
| **RQ2**: How should signals be combined into one score? | `weighted_max` and a plain weighted sum rank attacks equally well (ROC AUC difference −0.001, 95% CI [−0.009, 0.007]). At fixed bands the results differ sharply (89% vs 33% prevention), because the weighted sum compresses the score. Device signals carry most of the detection: removing them drops AUC from 0.88 to 0.62. | [`e3-roc`](experiments/results/e3-roc-20261208/report.md), [`e3-ablation`](experiments/results/e3-ablation-20261208/report.md), [`e3-sweep`](experiments/results/e3-sweep-20261207/report.md) |
| **RQ3**: How often must risk be re-evaluated, and at what cost? | The hybrid strategy S5 (event-driven, plus per-request for sensitive resources) matches per-request evaluation on prevention (89% each, logic level). On the live system at 60 req/s it runs **83% fewer** risk evaluations, has a p95 latency of **16.3 ms vs 26.5 ms**, and uses 40% less CPU across ADS, Risk Engine, Session Controller, OPA and Redis. Its overhead over mode A, which does no risk evaluation, is +7.6 ms p95. | [`e3-strategies`](experiments/results/e3-strategies-20261207/report.md), [`rq3-perf`](experiments/results/rq3-perf-20261208/report.md), [`e4-heartbeat`](experiments/results/e4-heartbeat-20261209/report.md) |

<p align="center"><img src="docs/img/session-timeline.png" alt="Grafana session timeline for a replayed token: ALLOW, then STEP_UP when the token appears from another device and network, then REVOKE once the same token is used from two contexts at once" width="100%"></p>

*A stolen session token replayed from another network (scenario A3, live system, Grafana session dashboard). The first attacker request is challenged (risk 48, device proof fails); when the token is then used from two contexts at once, the risk is overridden to 100 and the Session Controller revokes the session. Every row lists the rules that produced the decision.*

Known limitations, reported rather than hidden:

- **Undetected attack.** Low-and-slow exfiltration by malware on the user's own managed device (scenario A8) leaves no signal, and it caps ROC AUC near 0.89.
- **Blind window.** Killing the device agent gives an attacker a window as long as the heartbeat-missing threshold: 30 s, six missed beats at the 5 s interval (attack reads within 20 s of the kill still succeed; at 60 s it was 50 s). If a silent agent caused a hard deny, the attacker's window would always equal the gap a real user can tolerate. TrustWatch instead asks for an MFA done *after* the silence. This blocks the attacker exactly as before and never blocks the user, at the cost of one OTP after a long gap ([`e4b`](experiments/results/e4b-missing-threshold-step_up-20261208/report.md) vs [`deny`](experiments/results/e4b-missing-threshold-deny-20261208/report.md); ADR-7 in [`docs/policy.md`](docs/policy.md)).

All results so far are preliminary. The statistical design is written down in [`docs/experiment-protocol.md`](docs/experiment-protocol.md) and will be frozen before the official runs (planned for 24/01/2027). Each report names the commit it ran on, its seeds and its confidence intervals.

## Architecture

TrustWatch maps directly onto the NIST SP 800-207 Zero Trust Architecture roles.

```mermaid
flowchart LR
    U[User or attacker<br/>browser, token, device] -->|request + token| PEP[PEP<br/>Nginx auth_request]
    PEP -->|only if allowed| APP[Demo app<br/>sensitivity 0-3]
    PEP -->|auth subrequest| ADS[Access Decision Service]
    ADS --> OPA[PDP: OPA<br/>ABAC + risk bands]
    ADS --> RE[PDP: Risk Engine<br/>R_t from 5 signal groups]
    RE -->|risk crossed a band| SC[PA: Session Controller<br/>RESTRICT / REVOKE]
    ADS --> AUD[(Audit: Postgres)]
    AUD --> GRAF[Grafana]
    subgraph PIP [PIP: signal sources]
        KC[Keycloak<br/>login events, LoA, MFA]
        DEV[Device service<br/>heartbeat, posture]
        TEL[Session telemetry<br/>IP, UA, zone, rate]
    end
    PIP -->|new signal| RE
```

| NIST ZTA role | Component |
|---|---|
| Identity provider, PIP | Keycloak: OIDC, TOTP MFA, two Levels of Assurance via ACR, step-up per RFC 9470 |
| Policy Enforcement Point | Nginx `auth_request` gateway ([`deploy/nginx`](deploy/nginx)): the only route to the app |
| Policy Decision Point | Risk Engine ([`services/risk-engine`](services/risk-engine)) scores; OPA ([`deploy/opa`](deploy/opa)) decides |
| Policy Administrator | Access Decision Service ([`services/ads`](services/ads)) and Session Controller ([`services/session-controller`](services/session-controller)) |
| Policy Information Points | Device service with an HMAC-signed device proof, network zone, per-session telemetry in Redis |
| Audit | Every decision, risk update and enforcement action goes to Postgres, joined to the gateway log by `request_id` |

### Two modes on one stack

- **Mode A (baseline):** MFA at login plus RBAC. The session is trusted until token expiry.
- **Mode B (TrustWatch):** password login (LoA1). The risk score is re-evaluated continuously; MFA is requested only when risk or resource sensitivity requires it. An unregistered device needs MFA for anything above public data (ADR-8).
- **Mode B+ (control for RQ1):** the mode B policy and re-evaluation, but with MFA at every login as in mode A. A vs B+ isolates what continuous evaluation adds at the same login burden; B vs B+ isolates what risk-based step-up saves in MFA prompts.

Switching mode is a single environment variable, so all modes run identical scenarios on identical infrastructure.

### Risk model in short

- Rules in five groups produce points: **I**dentity, **D**evice, **S**ession, **N**etwork and **T**emporal.
- The groups are combined with `weighted_max` (β = 0.8) and smoothed with an asymmetric EWMA: risk rises at once and decays slowly.
- Near-certain evidence overrides the score to 100, for example the same token used from two contexts at the same time.
- The effective risk for a request adds resource sensitivity: `R_eff = R_t + 10·S`.
- OPA maps it to bands at 30/50/70/85 (monitor / step-up / restrict / revoke).
- Every score carries the list of rules that produced it, so each decision can be explained.

Design decisions in English: [`docs/decisions.md`](docs/decisions.md). Details (in Vietnamese): [`docs/risk-model.md`](docs/risk-model.md), [`docs/policy.md`](docs/policy.md), [`docs/signals.md`](docs/signals.md), [`docs/threat-model.md`](docs/threat-model.md).

### Re-evaluation strategies

| | Strategy |
|---|---|
| S1 | Every request |
| S2 | Periodic sweep, 5 s |
| S3 | Periodic sweep, 30 s |
| S4 | On PIP events, with a cache |
| **S5** (default) | Events, plus per-request for sensitivity ≥ 2, plus a heartbeat sweep |

## Quick start

Requires a Linux host or VM with Docker Engine and Compose v2 (tested on Ubuntu Server 24.04, 4 vCPU, 8 GB RAM). All application containers run as an unprivileged user. VM setup notes: [`docs/setup-vm.md`](docs/setup-vm.md).

```bash
make up          # create .env from .env.example, build and start the stack, wait for health checks
make test        # OPA unit tests + end-to-end tests through the gateway
make obs         # Prometheus + Grafana on http://<host>:3000
make demo SCENARIOS="A2 B10 B1"   # each scenario in mode A, then in mode B (MODES="A B+ B" adds the control)
make audit-demo  # ADS decisions joined with gateway responses
make reset       # wipe all state and rebuild
```

To use a browser from another machine, add `<host-ip> app.tw.lab kc.tw.lab` to its hosts file. The lab users and their lab-only credentials are in [`clients/twlib/twlib/lab_users.py`](clients/twlib/twlib/lab_users.py).

The 124 tests that need no Docker (61 unit tests for the Risk Engine, Session Controller, ADS, audit collector and shared library, 38 OPA policy tests, 25 logic-level attack and benign scenarios) run with `make test-local` (or `scripts/test-local.sh`) on Linux or Windows Git Bash. They need `uv` and an OPA 1.x binary. GitHub Actions runs `ruff` and the same suite on every push ([`.github/workflows/tests.yml`](.github/workflows/tests.yml)).

## Reproducing the experiments

The logic-level experiments run the real Risk Engine and OPA policy against a simulated clock, so thousands of runs take minutes:

```bash
make e2                  # RQ1: modes A, B and B+
make e3 E3=strategies    # RQ3: S1-S5
make e3 E3=sweep         # RQ2: aggregation, smoothing, thresholds
make e3 E3=roc           # RQ2: ROC / AUC
make e3 E3=ablation      # RQ2: signal-group ablation
make e4                  # missing heartbeat data
```

Each target is one `uv run` call (see the [`Makefile`](Makefile)), so the runners also work without `make`.

The live-level runs go through Keycloak, the gateway and every service:

```bash
make live-e2 SEEDS=5     # E2 live, 5 seeds per scenario and mode (MODES="A B B+")
make perf                # RQ3 latency and CPU/RAM: modes x strategies x load levels
```

Each run writes a Markdown report with Wilson and bootstrap confidence intervals and exact McNemar tests on paired seeds. Raw runs go to `experiments/runs/`, which Git ignores. The reports cited above are copied to [`experiments/results/`](experiments/results), together with the per-run rows of the live runs so their numbers can be recomputed.

## Scenarios

The scenarios are written as data in [`clients/simulator/scenarios/`](clients/simulator/scenarios). The same YAML drives both levels.

| Attacks | Benign |
|---|---|
| A1 password brute-force · A2 stolen session token · A3 concurrent token replay · A4 mid-session hijack · A5 device posture degradation · A5b device agent killed · A6 malware automation burst · A7 admin from an unmanaged device · A8 low-and-slow exfiltration · A9 stolen password used from the attacker's machine | B1 network change · B2 browser update · B3 heartbeat gap · B4 high legitimate rate · B5 new device · B6 long session · B7 remote MFA to sensitive data · B8 normal browsing · B9 password typo · B10 hotel Wi-Fi · B11 two devices |

## Repository layout

```
deploy/       Keycloak realm, Nginx PEP, OPA policies and tests, Prometheus, Grafana dashboards
services/     ads, risk-engine, session-controller, device-service, audit-collector, demo-app
libs/         twcommon: shared telemetry, device proof and key handling
clients/      twlib (headless OIDC login, device agent, network zones), scenario simulator
tests/        end-to-end tests inside the lab network; logic-level scenario tests
experiments/  experiment runners, statistics and reports; results/ holds the cited reports
scripts/      stack helpers, demo, live experiments, load test
docs/         design documents (in Vietnamese; English summary of the decisions in decisions.md)
```

## Tech stack

Python (FastAPI) · Open Policy Agent (Rego) · Keycloak · Nginx · Redis · PostgreSQL · Prometheus · Grafana · Docker Compose

## References

- NIST SP 800-207, *Zero Trust Architecture*, 2020.
- NIST SP 800-63B, *Digital Identity Guidelines: Authentication and Lifecycle Management*.
- RFC 9470, *OAuth 2.0 Step Up Authentication Challenge Protocol*, 2023.

## Lab credentials

The credentials in this repository (prefix `tw-lab-`) are for the isolated test lab only.
