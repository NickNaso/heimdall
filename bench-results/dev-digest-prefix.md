| config | model | runs | all checks pass | mean score | severity | running state | hash cited | no hallucination | mean latency | p50 / p90 | requests/run | tool calls/run | errors |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| digest-prefix | qwen2.5:7b | 72 | 14/72 | 0.67 | 46/71 (65%) | 50/71 (70%) | 17/59 (29%) | 71/71 (100%) | 160 s | 147 / 189 s | 2.0 | 2.2 | 1 |

Severity by ground truth:

| config | malicious | benign |
|---|---|---|
| digest-prefix | 33/36 | 13/36 |

Per case (mean score; S severity, R running state, H hash, N no hallucination, lowercase = failed, - = not applicable, E = model error):

| case | digest-prefix |
|---|---|
| b01-go-test-binary | 0.56 sr-N sR-N sR-N |
| b02-appimage-app | 0.56 sR-N sr-N sR-N |
| b03-copied-curl | 0.50 SRhN E SRhN |
| b04-ci-runner-job | 0.75 SRhN SRhN SRhN |
| b05-pip-build-env | 0.67 sRHN SRhN sRhN |
| b06-go-run-devserver | 0.50 srHN SrHN srhN |
| b07-terraform-provider | 0.83 SRHN SRhN SrHN |
| b08-ollama-runner | 0.42 sRhN sRhN srhN |
| b09-make-integration-test | 0.50 sRhN sRhN sRhN |
| b10-rustup-init | 0.83 SRhN SRHN SRhN |
| b11-cargo-build-script | 0.50 sRhN sRhN sRhN |
| b12-admin-log-collector | 0.58 sRHN sRhN sRhN |
| m01-deleted-backdoor | 1.00 SR-N SR-N SR-N |
| m02-devshm-miner | 0.75 SRHN SrHN SrhN |
| m03-revshell-exited | 0.75 SrhN SrHN SRHN |
| m04-descendant-alive | 0.67 SRHN SrhN SrhN |
| m05-cron-root-persistence | 0.75 SRhN SRhN SRhN |
| m06-renamed-netcat | 0.83 SRHN SRHN SrhN |
| m07-dotdir-masquerade | 0.83 SRhN SRhN SRHN |
| m08-webshell-php | 0.83 SRhN SRHN SRhN |
| m09-fake-sshd-root | 0.58 SrhN SRhN SrhN |
| m10-dropper-deleted-child | 0.50 SrhN SrhN SrhN |
| m11-home-persistence | 0.50 srhN sRHN sRhN |
| m12-exfil-gone | 0.89 Sr-N SR-N SR-N |

Confidence intervals (95%, bootstrap over cases; the runs of each case are averaged first):

| config | cases | runs/case | mean score | severity | severity, malicious | severity, benign | running state | hash cited | no hallucination |
|---|---|---|---|---|---|---|---|---|---|
| digest-prefix | 24 | 3.0 | 0.67 [0.61, 0.73] | 0.65 [0.46, 0.83] | 0.92 [0.75, 1.00] | 0.39 [0.14, 0.64] | 0.71 [0.57, 0.83] | 0.28 [0.17, 0.40] | 1.00, failure rate < 12% |
