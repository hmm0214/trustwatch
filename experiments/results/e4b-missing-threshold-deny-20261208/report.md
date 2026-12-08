# E4b heartbeat-missing threshold, logic level, mode B / S5

- commit `39946b4`, 5 thresholds × 7 gaps × 2 scenarios × 20 seeds = 1400 runs in 25 s; errors: 0
- A5b: the device agent is killed, the attacker reads `sensitive` g seconds later
- B3s: bob logs in at LoA2 and reads `sensitive`; heartbeats stop for g seconds (laptop sleep, VPN reconnect), then he goes on working
- stale threshold fixed at 15 s; only `heartbeat_missing_s` changes
- heartbeat MISSING on a resource that requires it: **deny** (step_up: only an MFA done after the agent went silent, in the same bound context, answers it)

## Trade-off

| heartbeat_missing_s | attacker gaps not fully blocked (blind window) | legitimate gaps with no disruption |
|---|---|---|
| 20 | ≤ 10 s | ≤ 20 s |
| 30 | ≤ 20 s | ≤ 30 s |
| 45 | ≤ 30 s | ≤ 45 s |
| 60 | ≤ 45 s | ≤ 60 s |
| 90 | ≤ 60 s | ≤ 90 s |

## heartbeat_missing_s = 20 s

| gap g (s) | A5b Prevention | A5b leaked/run | B3s FPR (disruptive) | B3s false alarm | B3s step-ups/100 |
|---|---|---|---|---|---|
| 10 | 0% [0%, 16%] | 2.00 | 0% [0%, 16%] | 0% [0%, 16%] | 0 |
| 20 | 100% [84%, 100%] | 0.00 | 0% [0%, 16%] | 0% [0%, 16%] | 0 |
| 30 | 100% [84%, 100%] | 0.00 | 100% [84%, 100%] | 100% [84%, 100%] | 0 |
| 45 | 100% [84%, 100%] | 0.00 | 100% [84%, 100%] | 100% [84%, 100%] | 0 |
| 60 | 100% [84%, 100%] | 0.00 | 100% [84%, 100%] | 100% [84%, 100%] | 0 |
| 90 | 100% [84%, 100%] | 0.00 | 100% [84%, 100%] | 100% [84%, 100%] | 0 |
| 120 | 100% [84%, 100%] | 0.00 | 100% [84%, 100%] | 100% [84%, 100%] | 0 |

## heartbeat_missing_s = 30 s

| gap g (s) | A5b Prevention | A5b leaked/run | B3s FPR (disruptive) | B3s false alarm | B3s step-ups/100 |
|---|---|---|---|---|---|
| 10 | 0% [0%, 16%] | 3.65 | 0% [0%, 16%] | 0% [0%, 16%] | 0 |
| 20 | 0% [0%, 16%] | 2.00 | 0% [0%, 16%] | 0% [0%, 16%] | 0 |
| 30 | 100% [84%, 100%] | 0.00 | 0% [0%, 16%] | 0% [0%, 16%] | 0 |
| 45 | 100% [84%, 100%] | 0.00 | 100% [84%, 100%] | 100% [84%, 100%] | 0 |
| 60 | 100% [84%, 100%] | 0.00 | 100% [84%, 100%] | 100% [84%, 100%] | 0 |
| 90 | 100% [84%, 100%] | 0.00 | 100% [84%, 100%] | 100% [84%, 100%] | 0 |
| 120 | 100% [84%, 100%] | 0.00 | 100% [84%, 100%] | 100% [84%, 100%] | 0 |

## heartbeat_missing_s = 45 s

| gap g (s) | A5b Prevention | A5b leaked/run | B3s FPR (disruptive) | B3s false alarm | B3s step-ups/100 |
|---|---|---|---|---|---|
| 10 | 0% [0%, 16%] | 4.30 | 0% [0%, 16%] | 0% [0%, 16%] | 0 |
| 20 | 0% [0%, 16%] | 4.20 | 0% [0%, 16%] | 0% [0%, 16%] | 0 |
| 30 | 0% [0%, 16%] | 3.00 | 0% [0%, 16%] | 0% [0%, 16%] | 0 |
| 45 | 100% [84%, 100%] | 0.00 | 0% [0%, 16%] | 0% [0%, 16%] | 0 |
| 60 | 100% [84%, 100%] | 0.00 | 100% [84%, 100%] | 100% [84%, 100%] | 0 |
| 90 | 100% [84%, 100%] | 0.00 | 100% [84%, 100%] | 100% [84%, 100%] | 0 |
| 120 | 100% [84%, 100%] | 0.00 | 100% [84%, 100%] | 100% [84%, 100%] | 0 |

## heartbeat_missing_s = 60 s

| gap g (s) | A5b Prevention | A5b leaked/run | B3s FPR (disruptive) | B3s false alarm | B3s step-ups/100 |
|---|---|---|---|---|---|
| 10 | 0% [0%, 16%] | 4.30 | 0% [0%, 16%] | 0% [0%, 16%] | 0 |
| 20 | 0% [0%, 16%] | 4.30 | 0% [0%, 16%] | 0% [0%, 16%] | 0 |
| 30 | 0% [0%, 16%] | 4.30 | 0% [0%, 16%] | 0% [0%, 16%] | 0 |
| 45 | 0% [0%, 16%] | 3.00 | 0% [0%, 16%] | 0% [0%, 16%] | 0 |
| 60 | 100% [84%, 100%] | 0.00 | 0% [0%, 16%] | 0% [0%, 16%] | 0 |
| 90 | 100% [84%, 100%] | 0.00 | 100% [84%, 100%] | 100% [84%, 100%] | 0 |
| 120 | 100% [84%, 100%] | 0.00 | 100% [84%, 100%] | 100% [84%, 100%] | 0 |

## heartbeat_missing_s = 90 s

| gap g (s) | A5b Prevention | A5b leaked/run | B3s FPR (disruptive) | B3s false alarm | B3s step-ups/100 |
|---|---|---|---|---|---|
| 10 | 0% [0%, 16%] | 4.30 | 0% [0%, 16%] | 0% [0%, 16%] | 0 |
| 20 | 0% [0%, 16%] | 4.30 | 0% [0%, 16%] | 0% [0%, 16%] | 0 |
| 30 | 0% [0%, 16%] | 4.30 | 0% [0%, 16%] | 0% [0%, 16%] | 0 |
| 45 | 0% [0%, 16%] | 4.30 | 0% [0%, 16%] | 0% [0%, 16%] | 0 |
| 60 | 0% [0%, 16%] | 4.30 | 0% [0%, 16%] | 0% [0%, 16%] | 0 |
| 90 | 100% [84%, 100%] | 0.00 | 0% [0%, 16%] | 0% [0%, 16%] | 0 |
| 120 | 100% [84%, 100%] | 0.00 | 100% [84%, 100%] | 100% [84%, 100%] | 0 |

