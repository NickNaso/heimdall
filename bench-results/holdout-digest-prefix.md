| config | model | runs | all checks pass | mean score | severity | running state | hash cited | no hallucination | mean latency | p50 / p90 | requests/run | tool calls/run | errors |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| digest-prefix | qwen2.5:7b | 18 | 4/18 | 0.65 | 13/17 (76%) | 13/17 (76%) | 2/15 (13%) | 17/17 (100%) | 174 s | 133 / 152 s | 2.0 | 2.0 | 1 |

Severity by ground truth:

| config | malicious | benign |
|---|---|---|
| digest-prefix | 5/9 | 8/9 |

Per case (mean score; S severity, R running state, H hash, N no hallucination, lowercase = failed, - = not applicable, E = model error):

| case | digest-prefix |
|---|---|
| b13-kubectl-copy | 0.58 SRhN sRhN SrhN |
| b14-cgo-probe | 0.92 SRHN SRhN SRHN |
| b15-compose-release | 0.75 SRhN SRhN SRhN |
| m13-kworker-deleted-root | 0.67 SR-N SR-N E |
| m14-busybox-renamed-lateral | 0.58 SrhN SRhN SrhN |
| m15-autostart-gvfsd | 0.42 sRhN srhN sRhN |

Confidence intervals (95%, bootstrap over cases; the runs of each case are averaged first):

| config | cases | runs/case | mean score | severity | severity, malicious | severity, benign | running state | hash cited | no hallucination |
|---|---|---|---|---|---|---|---|---|---|
| digest-prefix | 6 | 3.0 | 0.65 [0.53, 0.78] | 0.78 [0.44, 1.00] | 0.67 [0.00, 1.00] | 0.89 [0.67, 1.00] | 0.78 [0.56, 0.94] | 0.13 [0.00, 0.40] | 1.00, failure rate < 50% |
