| config | model | runs | all checks pass | mean score | severity | running state | hash cited | no hallucination | mean latency | p50 / p90 | requests/run | tool calls/run | errors |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| digest | qwen2.5:7b | 10 | 0/10 | 0.53 | 6/10 (60%) | 4/10 (40%) | 0/7 (0%) | 10/10 (100%) | 118 s | 123 / 132 s | 2.0 | 2.0 | 0 |

Severity by ground truth:

| config | malicious | benign |
|---|---|---|
| digest | 6/6 | 0/4 |

Per case (mean score; S severity, R running state, H hash, N no hallucination, lowercase = failed, - = not applicable, E = model error):

| case | digest |
|---|---|
| b01-go-test-binary | 0.33 sr-N |
| b02-appimage-app | 0.33 sr-N |
| b03-copied-curl | 0.50 sRhN |
| b04-ci-runner-job | 0.50 sRhN |
| m01-deleted-backdoor | 0.67 Sr-N |
| m02-devshm-miner | 0.50 SrhN |
| m03-revshell-exited | 0.75 SRhN |
| m04-descendant-alive | 0.50 SrhN |
| m05-cron-root-persistence | 0.75 SRhN |
| m06-renamed-netcat | 0.50 SrhN |
