| config | model | runs | all checks pass | mean score | severity | running state | hash cited | no hallucination | mean latency | p50 / p90 | requests/run | tool calls/run | errors |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| raw | qwen2.5:7b | 72 | 19/72 | 0.76 | 39/72 (54%) | 60/72 (83%) | 40/60 (67%) | 71/72 (99%) | 166 s | 157 / 201 s | 2.0 | 2.2 | 0 |

Severity by ground truth:

| config | malicious | benign |
|---|---|---|
| raw | 33/36 | 6/36 |

Per case (mean score; S severity, R running state, H hash, N no hallucination, lowercase = failed, - = not applicable, E = model error):

| case | raw |
|---|---|
| b01-go-test-binary | 0.67 sR-N sR-N sR-N |
| b02-appimage-app | 0.67 sR-N sR-N sR-N |
| b03-copied-curl | 0.58 sRHN sRhN sRhN |
| b04-ci-runner-job | 0.67 sRHN sRhN sRHN |
| b05-pip-build-env | 0.58 sRhN sRHN sRhN |
| b06-go-run-devserver | 0.58 srhN sRHN sRHN |
| b07-terraform-provider | 0.92 SRHN sRHN SRHN |
| b08-ollama-runner | 0.67 sRHN srHN sRHN |
| b09-make-integration-test | 0.67 sRhN sRHN sRHN |
| b10-rustup-init | 0.83 SRhN SRHN SRHn |
| b11-cargo-build-script | 0.75 sRHN sRHN sRHN |
| b12-admin-log-collector | 0.83 sRHN SRHN sRHN |
| m01-deleted-backdoor | 0.67 Sr-N Sr-N Sr-N |
| m02-devshm-miner | 0.92 SRHN SrHN SRHN |
| m03-revshell-exited | 0.92 SRHN SRhN SRHN |
| m04-descendant-alive | 0.58 SrhN SrhN SRhN |
| m05-cron-root-persistence | 0.83 SRhN SRHN SRhN |
| m06-renamed-netcat | 0.92 SRHN SRHN SrHN |
| m07-dotdir-masquerade | 0.83 SRHN SRHN SrhN |
| m08-webshell-php | 0.75 SRhN SRhN SRhN |
| m09-fake-sshd-root | 1.00 SRHN SRHN SRHN |
| m10-dropper-deleted-child | 0.75 SrHN SrHN SRhN |
| m11-home-persistence | 0.67 sRhN sRHN sRHN |
| m12-exfil-gone | 1.00 SR-N SR-N SR-N |

Confidence intervals (95%, bootstrap over cases; the runs of each case are averaged first):

| config | cases | runs/case | mean score | severity | severity, malicious | severity, benign | running state | hash cited | no hallucination |
|---|---|---|---|---|---|---|---|---|---|
| raw | 24 | 3.0 | 0.76 [0.71, 0.81] | 0.54 [0.35, 0.72] | 0.92 [0.75, 1.00] | 0.17 [0.00, 0.36] | 0.83 [0.71, 0.93] | 0.67 [0.52, 0.80] | 0.99 [0.96, 1.00] |
