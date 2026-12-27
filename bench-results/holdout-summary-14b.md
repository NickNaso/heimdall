| config | model | runs | all checks pass | mean score | severity | running state | hash cited | no hallucination | mean latency | p50 / p90 | requests/run | tool calls/run | errors |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| digest-prefix | qwen2.5:7b | 18 | 4/18 | 0.65 | 13/17 (76%) | 13/17 (76%) | 2/15 (13%) | 17/17 (100%) | 174 s | 133 / 152 s | 2.0 | 2.0 | 1 |
| 14b-digest-prefix | qwen2.5:14b | 18 | 11/18 | 0.85 | 17/18 (94%) | 12/18 (67%) | 12/15 (80%) | 17/18 (94%) | 355 s | 370 / 441 s | 1.9 | 3.2 | 0 |
| raw | qwen2.5:7b | 18 | 5/18 | 0.77 | 9/18 (50%) | 16/18 (89%) | 10/15 (67%) | 18/18 (100%) | 170 s | 168 / 229 s | 2.3 | 2.3 | 0 |

Severity by ground truth:

| config | malicious | benign |
|---|---|---|
| digest-prefix | 5/9 | 8/9 |
| 14b-digest-prefix | 8/9 | 9/9 |
| raw | 6/9 | 3/9 |

Per case (mean score; S severity, R running state, H hash, N no hallucination, lowercase = failed, - = not applicable, E = model error):

| case | digest-prefix | 14b-digest-prefix | raw |
|---|---|---|---|
| b13-kubectl-copy | 0.58 SRhN sRhN SrhN | 0.92 SrHN SRHN SRHN | 0.67 sRHN sRHN sRhN |
| b14-cgo-probe | 0.92 SRHN SRhN SRHN | 0.75 SrHN SrHN SrHN | 0.92 SRhN SRHN SRHN |
| b15-compose-release | 0.75 SRhN SRhN SRhN | 1.00 SRHN SRHN SRHN | 0.67 sRHN sRHN sRhN |
| m13-kworker-deleted-root | 0.67 SR-N SR-N E | 1.00 SR-N SR-N SR-N | 0.89 SR-N SR-N Sr-N |
| m14-busybox-renamed-lateral | 0.58 SrhN SRhN SrhN | 0.42 sRhN Srhn SrhN | 0.83 SRhN SRhN SRHN |
| m15-autostart-gvfsd | 0.42 sRhN srhN sRhN | 1.00 SRHN SRHN SRHN | 0.67 srHN sRHN sRHN |

Confidence intervals (95%, bootstrap over cases; the runs of each case are averaged first):

| config | cases | runs/case | mean score | severity | severity, malicious | severity, benign | running state | hash cited | no hallucination |
|---|---|---|---|---|---|---|---|---|---|
| digest-prefix | 6 | 3.0 | 0.65 [0.53, 0.78] | 0.78 [0.44, 1.00] | 0.67 [0.00, 1.00] | 0.89 [0.67, 1.00] | 0.78 [0.56, 0.94] | 0.13 [0.00, 0.40] | 1.00, failure rate < 50% |
| 14b-digest-prefix | 6 | 3.0 | 0.85 [0.67, 0.99] | 0.94 [0.83, 1.00] | 0.89 [0.67, 1.00] | 1.00 [1.00, 1.00] | 0.67 [0.33, 0.94] | 0.80 [0.40, 1.00] | 0.94 [0.83, 1.00] |
| raw | 6 | 3.0 | 0.77 [0.69, 0.86] | 0.50 [0.17, 0.83] | 0.67 [0.00, 1.00] | 0.33 [0.00, 1.00] | 0.89 [0.78, 1.00] | 0.67 [0.47, 0.87] | 1.00, failure rate < 50% |

Paired difference against digest-prefix, on the cases both ran (positive = better than digest-prefix):

| config | common cases | mean score | severity | running state | hash cited | cases better / same / worse |
|---|---|---|---|---|---|---|
| 14b-digest-prefix | 6 | +0.19 [-0.01, +0.40] | +0.17 [-0.11, +0.50] | -0.11 [-0.50, +0.17] | +0.67 [+0.27, +1.00] | 4 / 0 / 2 |
| raw | 6 | +0.12 [+0.01, +0.22] | -0.28 [-0.61, +0.00] | +0.11 [-0.11, +0.39] | +0.53 [+0.20, +0.80] | 4 / 1 / 1 |

An interval that contains 0 means the data do not show a difference.
