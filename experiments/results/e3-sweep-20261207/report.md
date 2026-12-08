# E3 sweep (RQ2), logic level, mode B / S5

- commit `eee7330`, 84 configs × 20 scenarios × 10 seeds = 16800 runs in 1072 s
- bands for level s: monitor s-20, step-up s, restrict s+20, revoke s+35 (101 = never by score)

## Default configuration

| aggregation | smoothing | α | level s | weights | Prevention | ADR | FPR | False alarm | MFA/100 | risk step-up/100 | MTTD med |
|---|---|---|---|---|---|---|---|---|---|---|---|
| weighted_max | asymmetric | 0.6 | 50 | default | 88.9% | 88.9% | 0.0% | 1.8% | 24.5 | 1.8 | 0.0 |

## Pareto front (prevention ↑, disruptive FP ↓, risk step-ups ↓)

| aggregation | smoothing | α | level s | weights | Prevention | ADR | FPR | False alarm | MFA/100 | risk step-up/100 | MTTD med |
|---|---|---|---|---|---|---|---|---|---|---|---|
| weighted_max | asymmetric | 0.2 | 50 | default | 88.9% | 88.9% | 0.0% | 1.8% | 24.5 | 1.8 | 0.0 |
| weighted_max | asymmetric | 0.4 | 50 | default | 88.9% | 88.9% | 0.0% | 1.8% | 24.5 | 1.8 | 0.0 |
| weighted_max | asymmetric | 0.6 | 50 | advisor-4group | 88.9% | 88.9% | 0.0% | 1.8% | 24.5 | 1.8 | 0.0 |
| weighted_max | asymmetric | 0.6 | 50 | default | 88.9% | 88.9% | 0.0% | 1.8% | 24.5 | 1.8 | 0.0 |
| weighted_max | asymmetric | 0.6 | 50 | device-heavy | 88.9% | 88.9% | 0.0% | 1.8% | 24.5 | 1.8 | 0.0 |
| weighted_max | asymmetric | 0.6 | 50 | equal | 88.9% | 88.9% | 0.0% | 1.8% | 24.5 | 1.8 | 0.0 |
| weighted_max | asymmetric | 0.6 | 50 | session-heavy | 88.9% | 88.9% | 0.0% | 1.8% | 24.5 | 1.8 | 0.0 |
| weighted_max | asymmetric | 0.8 | 50 | default | 88.9% | 88.9% | 0.0% | 1.8% | 24.5 | 1.8 | 0.0 |
| weighted | asymmetric | 0.2 | 40 | default | 70.0% | 88.9% | 0.0% | 0.0% | 22.7 | 0.0 | 1.0 |
| weighted | asymmetric | 0.4 | 40 | default | 70.0% | 88.9% | 0.0% | 0.0% | 22.7 | 0.0 | 1.0 |
| weighted | asymmetric | 0.6 | 40 | default | 70.0% | 88.9% | 0.0% | 0.0% | 22.7 | 0.0 | 1.0 |
| weighted | asymmetric | 0.8 | 40 | default | 70.0% | 88.9% | 0.0% | 0.0% | 22.7 | 0.0 | 1.0 |

## Aggregation × smoothing at s = 50, α = 0.6

| aggregation | smoothing | α | level s | weights | Prevention | ADR | FPR | False alarm | MFA/100 | risk step-up/100 | MTTD med |
|---|---|---|---|---|---|---|---|---|---|---|---|
| weighted_max | asymmetric | 0.6 | 50 | default | 88.9% | 88.9% | 0.0% | 1.8% | 24.5 | 1.8 | 0.0 |
| weighted_max | symmetric | 0.6 | 50 | default | 53.3% | 88.9% | 0.0% | 1.8% | 24.5 | 1.8 | 1.0 |
| weighted | asymmetric | 0.6 | 50 | default | 33.3% | 86.7% | 0.0% | 0.0% | 22.7 | 0.0 | 0.0 |
| weighted | symmetric | 0.6 | 50 | default | 33.3% | 86.7% | 0.0% | 0.0% | 22.7 | 0.0 | 2.0 |

## Weight profiles (one at a time, default otherwise)

| aggregation | smoothing | α | level s | weights | Prevention | ADR | FPR | False alarm | MFA/100 | risk step-up/100 | MTTD med |
|---|---|---|---|---|---|---|---|---|---|---|---|
| weighted_max | asymmetric | 0.6 | 50 | advisor-4group | 88.9% | 88.9% | 0.0% | 1.8% | 24.5 | 1.8 | 0.0 |
| weighted_max | asymmetric | 0.6 | 50 | default | 88.9% | 88.9% | 0.0% | 1.8% | 24.5 | 1.8 | 0.0 |
| weighted_max | asymmetric | 0.6 | 50 | device-heavy | 88.9% | 88.9% | 0.0% | 1.8% | 24.5 | 1.8 | 0.0 |
| weighted_max | asymmetric | 0.6 | 50 | equal | 88.9% | 88.9% | 0.0% | 1.8% | 24.5 | 1.8 | 0.0 |
| weighted_max | asymmetric | 0.6 | 50 | session-heavy | 88.9% | 88.9% | 0.0% | 1.8% | 24.5 | 1.8 | 0.0 |

## All configurations

| aggregation | smoothing | α | level s | weights | Prevention | ADR | FPR | False alarm | MFA/100 | risk step-up/100 | MTTD med |
|---|---|---|---|---|---|---|---|---|---|---|---|
| weighted_max | asymmetric | 0.2 | 50 | default | 88.9% | 88.9% | 0.0% | 1.8% | 24.5 | 1.8 | 0.0 |
| weighted_max | asymmetric | 0.4 | 50 | default | 88.9% | 88.9% | 0.0% | 1.8% | 24.5 | 1.8 | 0.0 |
| weighted_max | asymmetric | 0.6 | 50 | advisor-4group | 88.9% | 88.9% | 0.0% | 1.8% | 24.5 | 1.8 | 0.0 |
| weighted_max | asymmetric | 0.6 | 50 | default | 88.9% | 88.9% | 0.0% | 1.8% | 24.5 | 1.8 | 0.0 |
| weighted_max | asymmetric | 0.6 | 50 | device-heavy | 88.9% | 88.9% | 0.0% | 1.8% | 24.5 | 1.8 | 0.0 |
| weighted_max | asymmetric | 0.6 | 50 | equal | 88.9% | 88.9% | 0.0% | 1.8% | 24.5 | 1.8 | 0.0 |
| weighted_max | asymmetric | 0.6 | 50 | session-heavy | 88.9% | 88.9% | 0.0% | 1.8% | 24.5 | 1.8 | 0.0 |
| weighted_max | asymmetric | 0.8 | 50 | default | 88.9% | 88.9% | 0.0% | 1.8% | 24.5 | 1.8 | 0.0 |
| weighted_max | asymmetric | 0.2 | 45 | default | 88.9% | 88.9% | 0.0% | 20.0% | 24.5 | 10.9 | 0.0 |
| weighted_max | asymmetric | 0.4 | 45 | default | 88.9% | 88.9% | 0.0% | 20.0% | 24.5 | 10.9 | 0.0 |
| weighted_max | asymmetric | 0.6 | 45 | default | 88.9% | 88.9% | 0.0% | 20.0% | 24.5 | 10.9 | 0.0 |
| weighted_max | asymmetric | 0.8 | 45 | default | 88.9% | 88.9% | 0.0% | 20.0% | 24.5 | 10.9 | 0.0 |
| weighted_max | symmetric | 0.8 | 45 | default | 88.9% | 88.9% | 0.0% | 10.9% | 24.5 | 10.9 | 0.0 |
| weighted_max | asymmetric | 0.2 | 40 | default | 88.9% | 100.0% | 0.0% | 36.4% | 24.5 | 14.5 | 0.0 |
| weighted_max | asymmetric | 0.4 | 40 | default | 88.9% | 100.0% | 0.0% | 36.4% | 24.5 | 14.5 | 0.0 |
| weighted_max | asymmetric | 0.6 | 40 | default | 88.9% | 100.0% | 0.0% | 36.4% | 24.5 | 14.5 | 0.0 |
| weighted_max | asymmetric | 0.8 | 40 | default | 88.9% | 100.0% | 0.0% | 36.4% | 24.5 | 14.5 | 0.0 |
| weighted_max | symmetric | 0.6 | 40 | default | 88.9% | 100.0% | 0.0% | 27.3% | 24.5 | 14.5 | 0.0 |
| weighted_max | symmetric | 0.8 | 40 | default | 88.9% | 100.0% | 0.0% | 27.3% | 24.5 | 14.5 | 0.0 |
| weighted_max | asymmetric | 0.2 | 55 | default | 86.7% | 88.9% | 0.0% | 1.8% | 24.5 | 1.8 | 1.0 |
| weighted_max | asymmetric | 0.4 | 55 | default | 86.7% | 88.9% | 0.0% | 1.8% | 24.5 | 1.8 | 1.0 |
| weighted_max | asymmetric | 0.6 | 55 | default | 86.7% | 88.9% | 0.0% | 1.8% | 24.5 | 1.8 | 1.0 |
| weighted_max | asymmetric | 0.8 | 55 | default | 86.7% | 88.9% | 0.0% | 1.8% | 24.5 | 1.8 | 1.0 |
| weighted_max | symmetric | 0.8 | 50 | default | 75.6% | 88.9% | 0.0% | 1.8% | 24.5 | 1.8 | 1.0 |
| weighted | asymmetric | 0.2 | 40 | default | 70.0% | 88.9% | 0.0% | 0.0% | 22.7 | 0.0 | 1.0 |
| weighted | asymmetric | 0.4 | 40 | default | 70.0% | 88.9% | 0.0% | 0.0% | 22.7 | 0.0 | 1.0 |
| weighted | asymmetric | 0.6 | 40 | default | 70.0% | 88.9% | 0.0% | 0.0% | 22.7 | 0.0 | 1.0 |
| weighted | asymmetric | 0.8 | 40 | default | 70.0% | 88.9% | 0.0% | 0.0% | 22.7 | 0.0 | 1.0 |
| weighted_max | symmetric | 0.4 | 50 | default | 53.3% | 88.9% | 0.0% | 1.8% | 24.5 | 1.8 | 1.0 |
| weighted_max | symmetric | 0.4 | 55 | default | 53.3% | 88.9% | 0.0% | 1.8% | 24.5 | 1.8 | 1.5 |
| weighted_max | symmetric | 0.6 | 50 | default | 53.3% | 88.9% | 0.0% | 1.8% | 24.5 | 1.8 | 1.0 |
| weighted_max | symmetric | 0.6 | 55 | default | 53.3% | 88.9% | 0.0% | 1.8% | 24.5 | 1.8 | 1.0 |
| weighted_max | symmetric | 0.8 | 55 | default | 53.3% | 88.9% | 0.0% | 1.8% | 24.5 | 1.8 | 1.0 |
| weighted_max | symmetric | 0.4 | 45 | default | 53.3% | 88.9% | 0.0% | 10.9% | 24.5 | 10.9 | 1.0 |
| weighted_max | symmetric | 0.6 | 45 | default | 53.3% | 88.9% | 0.0% | 10.9% | 24.5 | 10.9 | 1.0 |
| weighted_max | symmetric | 0.2 | 40 | default | 53.3% | 100.0% | 0.0% | 18.2% | 24.5 | 14.5 | 0.0 |
| weighted_max | symmetric | 0.4 | 40 | default | 53.3% | 100.0% | 0.0% | 18.2% | 24.5 | 14.5 | 0.0 |
| weighted_max | symmetric | 0.2 | 45 | default | 50.0% | 88.9% | 0.0% | 10.9% | 24.5 | 10.9 | 1.0 |
| weighted_max | symmetric | 0.2 | 50 | default | 48.9% | 88.9% | 0.0% | 1.8% | 24.5 | 1.8 | 2.5 |
| weighted_max | symmetric | 0.2 | 55 | default | 44.4% | 86.7% | 0.0% | 1.8% | 24.5 | 1.8 | 2.0 |
| weighted_max | asymmetric | 0.2 | 60 | default | 43.3% | 88.9% | 0.0% | 1.8% | 22.7 | 0.0 | 1.0 |
| weighted_max | asymmetric | 0.4 | 60 | default | 43.3% | 88.9% | 0.0% | 1.8% | 22.7 | 0.0 | 1.0 |
| weighted_max | asymmetric | 0.6 | 60 | default | 43.3% | 88.9% | 0.0% | 1.8% | 22.7 | 0.0 | 1.0 |
| weighted_max | asymmetric | 0.8 | 60 | default | 43.3% | 88.9% | 0.0% | 1.8% | 22.7 | 0.0 | 1.0 |
| weighted_max | symmetric | 0.6 | 60 | default | 43.3% | 88.9% | 0.0% | 1.8% | 22.7 | 0.0 | 1.0 |
| weighted_max | symmetric | 0.8 | 60 | default | 43.3% | 88.9% | 0.0% | 1.8% | 22.7 | 0.0 | 1.0 |
| weighted_max | symmetric | 0.4 | 60 | default | 40.0% | 86.7% | 0.0% | 1.8% | 22.7 | 0.0 | 2.0 |
| weighted_max | symmetric | 0.2 | 60 | default | 34.4% | 85.6% | 0.0% | 1.8% | 22.7 | 0.0 | 2.0 |
| weighted | symmetric | 0.2 | 40 | default | 34.4% | 86.7% | 0.0% | 0.0% | 22.7 | 0.0 | 2.0 |
| weighted | symmetric | 0.4 | 40 | default | 34.4% | 88.9% | 0.0% | 0.0% | 22.7 | 0.0 | 1.0 |
| weighted | symmetric | 0.6 | 40 | default | 34.4% | 88.9% | 0.0% | 0.0% | 22.7 | 0.0 | 1.0 |
| weighted | symmetric | 0.8 | 40 | default | 34.4% | 88.9% | 0.0% | 0.0% | 22.7 | 0.0 | 1.0 |
| weighted | asymmetric | 0.2 | 45 | default | 33.3% | 88.9% | 0.0% | 0.0% | 22.7 | 0.0 | 1.0 |
| weighted | asymmetric | 0.2 | 50 | default | 33.3% | 86.7% | 0.0% | 0.0% | 22.7 | 0.0 | 0.0 |
| weighted | asymmetric | 0.2 | 55 | default | 33.3% | 85.6% | 0.0% | 0.0% | 22.7 | 0.0 | 0.0 |
| weighted | asymmetric | 0.2 | 60 | default | 33.3% | 74.4% | 0.0% | 0.0% | 22.7 | 0.0 | 0.0 |
| weighted | asymmetric | 0.4 | 45 | default | 33.3% | 88.9% | 0.0% | 0.0% | 22.7 | 0.0 | 1.0 |
| weighted | asymmetric | 0.4 | 50 | default | 33.3% | 86.7% | 0.0% | 0.0% | 22.7 | 0.0 | 0.0 |
| weighted | asymmetric | 0.4 | 55 | default | 33.3% | 85.6% | 0.0% | 0.0% | 22.7 | 0.0 | 0.0 |
| weighted | asymmetric | 0.4 | 60 | default | 33.3% | 74.4% | 0.0% | 0.0% | 22.7 | 0.0 | 0.0 |
| weighted | asymmetric | 0.6 | 45 | default | 33.3% | 88.9% | 0.0% | 0.0% | 22.7 | 0.0 | 1.0 |
| weighted | asymmetric | 0.6 | 50 | default | 33.3% | 86.7% | 0.0% | 0.0% | 22.7 | 0.0 | 0.0 |
| weighted | asymmetric | 0.6 | 55 | default | 33.3% | 85.6% | 0.0% | 0.0% | 22.7 | 0.0 | 0.0 |
| weighted | asymmetric | 0.6 | 60 | default | 33.3% | 74.4% | 0.0% | 0.0% | 22.7 | 0.0 | 0.0 |
| weighted | asymmetric | 0.8 | 45 | default | 33.3% | 88.9% | 0.0% | 0.0% | 22.7 | 0.0 | 1.0 |
| weighted | asymmetric | 0.8 | 50 | default | 33.3% | 86.7% | 0.0% | 0.0% | 22.7 | 0.0 | 0.0 |
| weighted | asymmetric | 0.8 | 55 | default | 33.3% | 85.6% | 0.0% | 0.0% | 22.7 | 0.0 | 0.0 |
| weighted | asymmetric | 0.8 | 60 | default | 33.3% | 74.4% | 0.0% | 0.0% | 22.7 | 0.0 | 0.0 |
| weighted | symmetric | 0.2 | 45 | default | 33.3% | 82.2% | 0.0% | 0.0% | 22.7 | 0.0 | 2.0 |
| weighted | symmetric | 0.2 | 50 | default | 33.3% | 72.2% | 0.0% | 0.0% | 22.7 | 0.0 | 2.0 |
| weighted | symmetric | 0.2 | 55 | default | 33.3% | 71.1% | 0.0% | 0.0% | 22.7 | 0.0 | 3.5 |
| weighted | symmetric | 0.2 | 60 | default | 33.3% | 56.7% | 0.0% | 0.0% | 22.7 | 0.0 | 2.0 |
| weighted | symmetric | 0.4 | 45 | default | 33.3% | 86.7% | 0.0% | 0.0% | 22.7 | 0.0 | 2.0 |
| weighted | symmetric | 0.4 | 50 | default | 33.3% | 86.7% | 0.0% | 0.0% | 22.7 | 0.0 | 2.0 |
| weighted | symmetric | 0.4 | 55 | default | 33.3% | 75.6% | 0.0% | 0.0% | 22.7 | 0.0 | 2.0 |
| weighted | symmetric | 0.4 | 60 | default | 33.3% | 61.1% | 0.0% | 0.0% | 22.7 | 0.0 | 2.0 |
| weighted | symmetric | 0.6 | 45 | default | 33.3% | 88.9% | 0.0% | 0.0% | 22.7 | 0.0 | 1.0 |
| weighted | symmetric | 0.6 | 50 | default | 33.3% | 86.7% | 0.0% | 0.0% | 22.7 | 0.0 | 2.0 |
| weighted | symmetric | 0.6 | 55 | default | 33.3% | 82.2% | 0.0% | 0.0% | 22.7 | 0.0 | 2.0 |
| weighted | symmetric | 0.6 | 60 | default | 33.3% | 64.4% | 0.0% | 0.0% | 22.7 | 0.0 | 2.0 |
| weighted | symmetric | 0.8 | 45 | default | 33.3% | 88.9% | 0.0% | 0.0% | 22.7 | 0.0 | 1.0 |
| weighted | symmetric | 0.8 | 50 | default | 33.3% | 86.7% | 0.0% | 0.0% | 22.7 | 0.0 | 1.0 |
| weighted | symmetric | 0.8 | 55 | default | 33.3% | 85.6% | 0.0% | 0.0% | 22.7 | 0.0 | 2.0 |
| weighted | symmetric | 0.8 | 60 | default | 33.3% | 65.6% | 0.0% | 0.0% | 22.7 | 0.0 | 2.0 |
