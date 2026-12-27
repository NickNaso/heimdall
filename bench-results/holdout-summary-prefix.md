| config | model | runs | all checks pass | mean score | severity | running state | hash cited | no hallucination | mean latency | p50 / p90 | requests/run | tool calls/run | errors |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| raw | qwen2.5:7b | 18 | 5/18 | 0.77 | 9/18 (50%) | 16/18 (89%) | 10/15 (67%) | 18/18 (100%) | 170 s | 168 / 229 s | 2.3 | 2.3 | 0 |
| digest | qwen2.5:7b | 18 | 6/18 | 0.75 | 15/18 (83%) | 14/18 (78%) | 4/15 (27%) | 18/18 (100%) | 147 s | 149 / 171 s | 2.0 | 2.0 | 0 |
| digest-prefix | qwen2.5:7b | 18 | 4/18 | 0.65 | 13/17 (76%) | 13/17 (76%) | 2/15 (13%) | 17/17 (100%) | 174 s | 133 / 152 s | 2.0 | 2.0 | 1 |

Severity by ground truth:

| config | malicious | benign |
|---|---|---|
| raw | 6/9 | 3/9 |
| digest | 6/9 | 9/9 |
| digest-prefix | 5/9 | 8/9 |

Per case (mean score; S severity, R running state, H hash, N no hallucination, lowercase = failed, - = not applicable, E = model error):

| case | raw | digest | digest-prefix |
|---|---|---|---|
| b13-kubectl-copy | 0.67 sRHN sRHN sRhN | 0.83 SRHN SRhN SRhN | 0.58 SRhN sRhN SrhN |
| b14-cgo-probe | 0.92 SRhN SRHN SRHN | 0.92 SRhN SRHN SRHN | 0.92 SRHN SRhN SRHN |
| b15-compose-release | 0.67 sRHN sRHN sRhN | 0.83 SRhN SRHN SRhN | 0.75 SRhN SRhN SRhN |
| m13-kworker-deleted-root | 0.89 SR-N SR-N Sr-N | 0.89 Sr-N SR-N SR-N | 0.67 SR-N SR-N E |
| m14-busybox-renamed-lateral | 0.83 SRhN SRhN SRHN | 0.50 SrhN SrhN SrhN | 0.58 SrhN SRhN SrhN |
| m15-autostart-gvfsd | 0.67 srHN sRHN sRHN | 0.50 sRhN sRhN sRhN | 0.42 sRhN srhN sRhN |

Confidence intervals (95%, bootstrap over cases; the runs of each case are averaged first):

| config | cases | runs/case | mean score | severity | severity, malicious | severity, benign | running state | hash cited | no hallucination |
|---|---|---|---|---|---|---|---|---|---|
| raw | 6 | 3.0 | 0.77 [0.69, 0.86] | 0.50 [0.17, 0.83] | 0.67 [0.00, 1.00] | 0.33 [0.00, 1.00] | 0.89 [0.78, 1.00] | 0.67 [0.47, 0.87] | 1.00, failure rate < 50% |
| digest | 6 | 3.0 | 0.75 [0.61, 0.88] | 0.83 [0.50, 1.00] | 0.67 [0.00, 1.00] | 1.00 [1.00, 1.00] | 0.78 [0.44, 1.00] | 0.27 [0.07, 0.47] | 1.00, failure rate < 50% |
| digest-prefix | 6 | 3.0 | 0.65 [0.53, 0.78] | 0.78 [0.44, 1.00] | 0.67 [0.00, 1.00] | 0.89 [0.67, 1.00] | 0.78 [0.56, 0.94] | 0.13 [0.00, 0.40] | 1.00, failure rate < 50% |

Paired difference against raw, on the cases both ran (positive = better than raw):

| config | common cases | mean score | severity | running state | hash cited | cases better / same / worse |
|---|---|---|---|---|---|---|
| digest | 6 | -0.03 [-0.17, +0.11] | +0.33 [+0.00, +0.67] | -0.11 [-0.50, +0.17] | -0.40 [-0.73, -0.13] | 2 / 2 / 2 |
| digest-prefix | 6 | -0.12 [-0.22, -0.01] | +0.28 [+0.00, +0.61] | -0.11 [-0.39, +0.11] | -0.53 [-0.80, -0.20] | 1 / 1 / 4 |

An interval that contains 0 means the data do not show a difference.
