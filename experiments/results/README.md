# Experiment results

All results here are **preliminary**: they were run while the system was still being developed, before the experiment protocol is frozen (planned for 24/01/2027). The official runs will be repeated on the frozen protocol and reported separately. Each report names its commit, seeds and confidence intervals. Live runs also keep their raw per-run rows (`outcomes.jsonl`, `windows.jsonl` for the load test), so the numbers in each report can be recomputed.

Some folders are kept only as a record of how the results changed after a design decision. The table says which report is current for each question.

## Current

| Question | Report | Level | What it shows |
|---|---|---|---|
| RQ1 | [`e2-live-abbplus-20261209`](e2-live-abbplus-20261209/report.md) | live, 5 seeds | Modes A, B and B+ on the full scenario set (10 attacks, 10 benign; B6 is logic-only). Prevention A 20%, B 90%, B+ 90%; 0/50 disrupted sessions; MFA prompts per 100 sessions A 110, B 26, B+ 110 |
| RQ1 | [`e2-logic-abbplus-20261209`](e2-logic-abbplus-20261209/report.md) | logic, 30/50 seeds | Same comparison at logic level: 300 attack runs and 550 benign sessions per mode |
| RQ2 | [`e3-roc-20261208`](e3-roc-20261208/report.md) | logic, 30 seeds | ROC / AUC of the two aggregations (H2) |
| RQ2 | [`e3-ablation-20261208`](e3-ablation-20261208/report.md) | logic, 20 seeds | Removing one signal group at a time |
| RQ2 | [`e3-sweep-20261207`](e3-sweep-20261207/report.md) | logic, 10 seeds | Aggregation × smoothing × α × threshold × weights |
| RQ3 | [`e3-strategies-20261207`](e3-strategies-20261207/report.md) | logic, 20 seeds | Re-evaluation strategies S1–S5 |
| RQ3 | [`rq3-perf-20261208`](rq3-perf-20261208/report.md) | live, load test | Latency, evaluations per minute, CPU and RAM by mode and strategy |
| Missing data | [`e4-heartbeat-20261209`](e4-heartbeat-20261209/report.md) | logic, 20 seeds | Heartbeat gap length vs blind window, with the 30 s threshold |
| Missing data | [`e4b-missing-threshold-step_up-20261208`](e4b-missing-threshold-step_up-20261208/report.md), [`…-deny-20261208`](e4b-missing-threshold-deny-20261208/report.md), [`…-b3internal-20261209`](e4b-missing-threshold-step_up-b3internal-20261209/report.md) | logic, 20 seeds | Threshold sweep, hard deny vs step-up (ADR-7) |

The E3 reports were run on the nine-attack set, before scenario A9 and ADR-8 were added on 09/12; ADR-8 does not change any of those nine scenarios at logic level.

## Superseded (kept as a record)

| Report | Replaced by | Why |
|---|---|---|
| `e2-live-20261207` | `e2-live-abbplus-20261209` | first live run, 1 seed |
| `e2-live-5seed-20261208` | `e2-live-abbplus-20261209` | modes A and B only, heartbeat-missing threshold 60 s |
| `e2-live-5seed-20261209` | `e2-live-abbplus-20261209` | modes A and B only (30 s threshold); its mode B runs are reused in the current report |
| `e2-logic-20261207` | `e2-logic-abbplus-20261209` | modes A and B, threshold 60 s, before A9 |
| `e2-logic-20261209` | `e2-logic-abbplus-20261209` | modes A and B, threshold 30 s, before A9 |
| `e4-heartbeat-20261208` | `e4-heartbeat-20261209` | threshold 60 s |

Comparing only modes A and B mixes two effects: continuous evaluation and the login policy (mode A asks for MFA at every login, mode B does not; ADR-1). Mode B+ was added on 09/12 to separate them, which is why the A-vs-B reports are superseded.
