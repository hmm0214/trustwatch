# E3 ROC (RQ2, H2), logic level, mode B / S5, enforcement off

- commit `b8d0fa9`, 4 configs × 20 scenarios × 30 seeds = 2400 runs in 185 s; errors: 0
- every band set to 101, so no step-up, restrict or revoke changes the trajectory; the score is the peak R_t of the attacked session after attack start (attack) or of any session (benign)
- positives: 270 attack runs; negatives: 330 benign runs; AUC CI: stratified paired bootstrap, 2000 resamples, seed 7

## AUC and detection rate at a false-alarm budget

| config | AUC [95% CI] | AUC without A8 | TPR @ FPR≤1% (threshold) | TPR @ FPR≤5% | TPR @ FPR≤10% |
|---|---|---|---|---|---|
| weighted|symmetric|a=0.6 | 0.884 [0.844, 0.918] | 0.995 [0.990, 0.998] | 71.1% (≥13) | 88.9% (≥10) | 88.9% (≥10) |
| weighted|asymmetric|a=0.6 | 0.876 [0.837, 0.910] | 0.985 [0.978, 0.991] | 71.1% (≥13) | 80.0% (≥11) | 80.0% (≥11) |
| weighted_max|symmetric|a=0.6 | 0.873 [0.833, 0.908] | 0.982 [0.970, 0.992] | 23.0% (≥58) | 88.9% (≥31) | 88.9% (≥31) |
| weighted_max|asymmetric|a=0.6 | 0.875 [0.835, 0.910] | 0.984 [0.973, 0.993] | 23.0% (≥68) | 88.9% (≥32) | 88.9% (≥32) |

A8 (slow exfiltration from the user's own device) leaves no context signal, so its 30 runs score 0 and cap every AUC near 0.89; the second column leaves them out.

## Paired AUC differences

| difference | ΔAUC | 95% CI | CI excludes 0 | ΔAUC without A8 [95% CI] |
|---|---|---|---|---|
| weighted|asymmetric|a=0.6 - weighted|symmetric|a=0.6 | -0.008 | [-0.013, -0.004] | yes | -0.009 [-0.014, -0.005] |
| weighted_max|symmetric|a=0.6 - weighted|symmetric|a=0.6 | -0.011 | [-0.019, -0.005] | yes | -0.012 [-0.022, -0.005] |
| weighted_max|symmetric|a=0.6 - weighted|asymmetric|a=0.6 | -0.003 | [-0.012, +0.006] | no | -0.003 [-0.014, +0.006] |
| weighted_max|asymmetric|a=0.6 - weighted|symmetric|a=0.6 | -0.009 | [-0.015, -0.004] | yes | -0.010 [-0.018, -0.004] |
| weighted_max|asymmetric|a=0.6 - weighted|asymmetric|a=0.6 | -0.001 | [-0.009, +0.007] | no | -0.001 [-0.010, +0.007] |
| weighted_max|asymmetric|a=0.6 - weighted_max|symmetric|a=0.6 | +0.002 | [+0.001, +0.004] | yes | +0.002 [+0.001, +0.004] |

## Peak risk per scenario: median (min–max)

| scenario | label | weighted|symmetric|a=0.6 | weighted|asymmetric|a=0.6 | weighted_max|symmetric|a=0.6 | weighted_max|asymmetric|a=0.6 |
|---|---|---|---|---|---|
| A1 | attack | 30 (30–35) | 30 (30–35) | 48 (48–68) | 48 (48–68) |
| A2 | attack | 31 (22–34) | 31 (23–34) | 48 (46–48) | 48 (48–48) |
| A3 | attack | 100 (100–100) | 100 (100–100) | 100 (100–100) | 100 (100–100) |
| A4 | attack | 38 (28–42) | 38 (28–42) | 48 (48–48) | 48 (48–48) |
| A5 | attack | 10 (10–16) | 10 (10–20) | 32 (31–32) | 32 (32–32) |
| A5b | attack | 11 (11–18) | 11 (11–22) | 36 (35–36) | 36 (36–36) |
| A6 | attack | 26 (16–26) | 30 (20–30) | 62 (34–62) | 72 (44–72) |
| A7 | attack | 14 (13–18) | 14 (13–18) | 32 (32–32) | 32 (32–32) |
| A8 | attack | 0 (0–0) | 0 (0–0) | 0 (0–0) | 0 (0–0) |
| B1 | benign | 6 (6–6) | 8 (8–8) | 22 (22–22) | 28 (28–28) |
| B10 | benign | 8 (8–8) | 8 (8–8) | 28 (28–28) | 28 (28–28) |
| B11 | benign | 4 (4–4) | 4 (4–4) | 12 (12–12) | 12 (12–12) |
| B2 | benign | 8 (8–8) | 10 (10–10) | 17 (17–17) | 20 (20–20) |
| B3 | benign | 5 (3–5) | 7 (3–7) | 12 (12–12) | 12 (12–12) |
| B4 | benign | 3 (3–3) | 3 (3–3) | 12 (12–12) | 12 (12–12) |
| B5 | benign | 3 (3–3) | 3 (3–3) | 12 (12–12) | 12 (12–12) |
| B6 | benign | 3 (3–3) | 3 (3–3) | 12 (12–12) | 12 (12–12) |
| B7 | benign | 4 (3–4) | 4 (3–4) | 12 (12–12) | 12 (12–12) |
| B8 | benign | 3 (3–3) | 3 (3–3) | 12 (12–12) | 12 (12–12) |
| B9 | benign | 6 (6–12) | 6 (6–12) | 24 (24–48) | 24 (24–48) |

ROC points for plotting: `roc_points.csv`.
