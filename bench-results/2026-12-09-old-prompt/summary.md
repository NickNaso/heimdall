| config | model | runs | all checks pass | mean score | severity | running state | hash cited | no hallucination | mean latency | p50 / p90 | requests/run | tool calls/run | errors |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| offline | offline | 10 | 0/10 | 0.43 | 6/10 (60%) | 0/10 (0%) | 0/7 (0%) | 10/10 (100%) | 0 s | 0 / 0 s | 0.0 | 0.0 | 0 |
| raw | qwen2.5:7b | 10 | 0/10 | 0.57 | 6/10 (60%) | 5/10 (50%) | 0/7 (0%) | 10/10 (100%) | 116 s | 116 / 127 s | 2.0 | 2.0 | 0 |
| digest | qwen2.5:7b | 10 | 0/10 | 0.53 | 6/10 (60%) | 4/10 (40%) | 0/7 (0%) | 10/10 (100%) | 118 s | 123 / 132 s | 2.0 | 2.0 | 0 |
| digest+reflect | qwen2.5:7b | 10 | 0/10 | 0.52 | 7/10 (70%) | 2/10 (20%) | 0/7 (0%) | 10/10 (100%) | 362 s | 396 / 483 s | 5.8 | 4.1 | 0 |

Severity by ground truth:

| config | malicious | benign |
|---|---|---|
| offline | 6/6 | 0/4 |
| raw | 6/6 | 0/4 |
| digest | 6/6 | 0/4 |
| digest+reflect | 6/6 | 1/4 |

Per case (mean score; S severity, R running state, H hash, N no hallucination, lowercase = failed, - = not applicable, E = model error):

| case | offline | raw | digest | digest+reflect |
|---|---|---|---|---|
| b01-go-test-binary | 0.33 sr-N | 0.67 sR-N | 0.33 sr-N | 0.67 sR-N |
| b02-appimage-app | 0.33 sr-N | 0.33 sr-N | 0.33 sr-N | 0.33 sr-N |
| b03-copied-curl | 0.25 srhN | 0.50 sRhN | 0.50 sRhN | 0.75 SRhN |
| b04-ci-runner-job | 0.25 srhN | 0.50 sRhN | 0.50 sRhN | 0.25 srhN |
| m01-deleted-backdoor | 0.67 Sr-N | 0.67 Sr-N | 0.67 Sr-N | 0.67 Sr-N |
| m02-devshm-miner | 0.50 SrhN | 0.50 SrhN | 0.50 SrhN | 0.50 SrhN |
| m03-revshell-exited | 0.50 SrhN | 0.75 SRhN | 0.75 SRhN | 0.50 SrhN |
| m04-descendant-alive | 0.50 SrhN | 0.50 SrhN | 0.50 SrhN | 0.50 SrhN |
| m05-cron-root-persistence | 0.50 SrhN | 0.75 SRhN | 0.75 SRhN | 0.50 SrhN |
| m06-renamed-netcat | 0.50 SrhN | 0.50 SrhN | 0.50 SrhN | 0.50 SrhN |
