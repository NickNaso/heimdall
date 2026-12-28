| config | model | runs | all checks pass | mean score | severity | running state | hash cited | no hallucination | mean latency | p50 / p90 | requests/run | tool calls/run | errors |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 14b-digest-prefix | qwen2.5:14b | 18 | 14/18 | 0.88 | 17/18 (94%) | 15/18 (83%) | 12/15 (80%) | 16/18 (89%) | 355 s | 370 / 441 s | 1.9 | 3.2 | 0 |

Severity by ground truth:

| config | malicious | benign |
|---|---|---|
| 14b-digest-prefix | 8/9 | 9/9 |

Per case (mean score; S severity, R running state, H hash, N no hallucination, lowercase = failed, - = not applicable, E = model error):

| case | 14b-digest-prefix |
|---|---|
| b13-kubectl-copy | 1.00 SRHN SRHN SRHN |
| b14-cgo-probe | 0.92 SRHN SrHN SRHN |
| b15-compose-release | 1.00 SRHN SRHN SRHN |
| m13-kworker-deleted-root | 1.00 SR-N SR-N SR-N |
| m14-busybox-renamed-lateral | 0.33 sRhN Srhn Srhn |
| m15-autostart-gvfsd | 1.00 SRHN SRHN SRHN |

Confidence intervals (95%, bootstrap over cases; the runs of each case are averaged first):

| config | cases | runs/case | mean score | severity | severity, malicious | severity, benign | running state | hash cited | no hallucination |
|---|---|---|---|---|---|---|---|---|---|
| 14b-digest-prefix | 6 | 3.0 | 0.88 [0.65, 1.00] | 0.94 [0.83, 1.00] | 0.89 [0.67, 1.00] | 1.00 [1.00, 1.00] | 0.83 [0.61, 1.00] | 0.80 [0.40, 1.00] | 0.89 [0.67, 1.00] |
