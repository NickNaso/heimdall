| config | model | runs | all checks pass | mean score | severity | running state | hash cited | no hallucination | mean latency | p50 / p90 | requests/run | tool calls/run | errors |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| raw | qwen2.5:7b | 18 | 5/18 | 0.77 | 9/18 (50%) | 16/18 (89%) | 10/15 (67%) | 18/18 (100%) | 170 s | 168 / 229 s | 2.3 | 2.3 | 0 |

Severity by ground truth:

| config | malicious | benign |
|---|---|---|
| raw | 6/9 | 3/9 |

Per case (mean score; S severity, R running state, H hash, N no hallucination, lowercase = failed, - = not applicable, E = model error):

| case | raw |
|---|---|
| b13-kubectl-copy | 0.67 sRHN sRHN sRhN |
| b14-cgo-probe | 0.92 SRhN SRHN SRHN |
| b15-compose-release | 0.67 sRHN sRHN sRhN |
| m13-kworker-deleted-root | 0.89 SR-N SR-N Sr-N |
| m14-busybox-renamed-lateral | 0.83 SRhN SRhN SRHN |
| m15-autostart-gvfsd | 0.67 srHN sRHN sRHN |

Confidence intervals (95%, bootstrap over cases; the runs of each case are averaged first):

| config | cases | runs/case | mean score | severity | severity, malicious | severity, benign | running state | hash cited | no hallucination |
|---|---|---|---|---|---|---|---|---|---|
| raw | 6 | 3.0 | 0.77 [0.69, 0.86] | 0.50 [0.17, 0.83] | 0.67 [0.00, 1.00] | 0.33 [0.00, 1.00] | 0.89 [0.78, 1.00] | 0.67 [0.47, 0.87] | 1.00, failure rate < 50% |
