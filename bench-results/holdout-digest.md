| config | model | runs | all checks pass | mean score | severity | running state | hash cited | no hallucination | mean latency | p50 / p90 | requests/run | tool calls/run | errors |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| digest | qwen2.5:7b | 18 | 6/18 | 0.75 | 15/18 (83%) | 14/18 (78%) | 4/15 (27%) | 18/18 (100%) | 147 s | 149 / 171 s | 2.0 | 2.0 | 0 |

Severity by ground truth:

| config | malicious | benign |
|---|---|---|
| digest | 6/9 | 9/9 |

Per case (mean score; S severity, R running state, H hash, N no hallucination, lowercase = failed, - = not applicable, E = model error):

| case | digest |
|---|---|
| b13-kubectl-copy | 0.83 SRHN SRhN SRhN |
| b14-cgo-probe | 0.92 SRhN SRHN SRHN |
| b15-compose-release | 0.83 SRhN SRHN SRhN |
| m13-kworker-deleted-root | 0.89 Sr-N SR-N SR-N |
| m14-busybox-renamed-lateral | 0.50 SrhN SrhN SrhN |
| m15-autostart-gvfsd | 0.50 sRhN sRhN sRhN |

Confidence intervals (95%, bootstrap over cases; the runs of each case are averaged first):

| config | cases | runs/case | mean score | severity | severity, malicious | severity, benign | running state | hash cited | no hallucination |
|---|---|---|---|---|---|---|---|---|---|
| digest | 6 | 3.0 | 0.75 [0.61, 0.88] | 0.83 [0.50, 1.00] | 0.67 [0.00, 1.00] | 1.00 [1.00, 1.00] | 0.78 [0.44, 1.00] | 0.27 [0.07, 0.47] | 1.00, failure rate < 50% |
