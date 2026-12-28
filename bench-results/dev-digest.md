| config | model | runs | all checks pass | mean score | severity | running state | hash cited | no hallucination | mean latency | p50 / p90 | requests/run | tool calls/run | errors |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| digest | qwen2.5:7b | 69 | 13/69 | 0.70 | 48/69 (70%) | 54/69 (78%) | 13/57 (23%) | 69/69 (100%) | 162 s | 157 / 192 s | 2.0 | 2.2 | 0 |

Severity by ground truth:

| config | malicious | benign |
|---|---|---|
| digest | 33/36 | 15/33 |

Per case (mean score; S severity, R running state, H hash, N no hallucination, lowercase = failed, - = not applicable, E = model error):

| case | digest |
|---|---|
| b01-go-test-binary | 0.56 sR-N sR-N sr-N |
| b02-appimage-app | 0.56 sr-N sR-N sR-N |
| b03-copied-curl | 0.75 SRhN SRhN SRhN |
| b04-ci-runner-job | 0.75 SRhN SRhN SRhN |
| b05-pip-build-env | 0.67 sRhN sRhN SRHN |
| b06-go-run-devserver | 0.58 sRhN SRhN SrhN |
| b08-ollama-runner | 0.42 sRhN srhN sRhN |
| b09-make-integration-test | 0.50 sRhN sRhN sRhN |
| b10-rustup-init | 0.83 SRhN SRHN SRhN |
| b11-cargo-build-script | 0.67 SrhN SRhN SRhN |
| b12-admin-log-collector | 0.67 sRHN sRHN sRhN |
| m01-deleted-backdoor | 0.89 SR-N Sr-N SR-N |
| m02-devshm-miner | 0.75 SRhN SRHN SrhN |
| m03-revshell-exited | 0.83 SRhN SRHN SRhN |
| m04-descendant-alive | 0.75 SRhN SRhN SRhN |
| m05-cron-root-persistence | 0.75 SRhN SrhN SRHN |
| m06-renamed-netcat | 0.83 SRHN SrhN SRHN |
| m07-dotdir-masquerade | 0.58 SRhN SrhN SrhN |
| m08-webshell-php | 0.67 SrhN SRhN SRhN |
| m09-fake-sshd-root | 0.83 SRhN SRHN SRhN |
| m10-dropper-deleted-child | 0.75 SRHN SRhN SrhN |
| m11-home-persistence | 0.58 sRHN sRHN srhN |
| m12-exfil-gone | 0.89 SR-N Sr-N SR-N |

Confidence intervals (95%, bootstrap over cases; the runs of each case are averaged first):

| config | cases | runs/case | mean score | severity | severity, malicious | severity, benign | running state | hash cited | no hallucination |
|---|---|---|---|---|---|---|---|---|---|
| digest | 23 | 3.0 | 0.70 [0.65, 0.75] | 0.70 [0.51, 0.87] | 0.92 [0.75, 1.00] | 0.45 [0.18, 0.73] | 0.78 [0.71, 0.86] | 0.23 [0.12, 0.33] | 1.00, failure rate < 13% |
