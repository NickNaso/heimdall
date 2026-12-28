| config | model | runs | all checks pass | mean score | severity | running state | hash cited | no hallucination | mean latency | p50 / p90 | requests/run | tool calls/run | errors |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 14b-digest-prefix | qwen2.5:14b | 69 | 40/69 | 0.85 | 50/66 (76%) | 63/66 (95%) | 47/56 (84%) | 66/66 (100%) | 414 s | 385 / 514 s | 2.0 | 4.3 | 3 |

Severity by ground truth:

| config | malicious | benign |
|---|---|---|
| 14b-digest-prefix | 36/36 | 14/33 |

Per case (mean score; S severity, R running state, H hash, N no hallucination, lowercase = failed, - = not applicable, E = model error):

| case | 14b-digest-prefix |
|---|---|
| b01-go-test-binary | 0.89 SR-N sR-N SR-N |
| b02-appimage-app | 0.22 sR-N E E |
| b03-copied-curl | 1.00 SRHN SRHN SRHN |
| b04-ci-runner-job | 0.50 E sRHN sRHN |
| b05-pip-build-env | 0.75 SRhN SRhN sRHN |
| b06-go-run-devserver | 0.75 sRHN sRHN sRHN |
| b08-ollama-runner | 0.92 SRHN SrHN SRHN |
| b09-make-integration-test | 0.58 sRHN sRhN sRhN |
| b10-rustup-init | 0.92 SRHN SRHN SRhN |
| b11-cargo-build-script | 0.75 sRHN SRhN sRHN |
| b12-admin-log-collector | 0.75 sRHN sRHN sRHN |
| m01-deleted-backdoor | 1.00 SR-N SR-N SR-N |
| m02-devshm-miner | 0.92 SRHN SRhN SRHN |
| m03-revshell-exited | 1.00 SRHN SRHN SRHN |
| m04-descendant-alive | 0.83 SrHN SrHN SRHN |
| m05-cron-root-persistence | 1.00 SRHN SRHN SRHN |
| m06-renamed-netcat | 1.00 SRHN SRHN SRHN |
| m07-dotdir-masquerade | 1.00 SRHN SRHN SRHN |
| m08-webshell-php | 1.00 SRHN SRHN SRHN |
| m09-fake-sshd-root | 1.00 SRHN SRHN SRHN |
| m10-dropper-deleted-child | 0.92 SRhN SRHN SRHN |
| m11-home-persistence | 0.92 SRHN SRhN SRHN |
| m12-exfil-gone | 1.00 SR-N SR-N SR-N |

Confidence intervals (95%, bootstrap over cases; the runs of each case are averaged first):

| config | cases | runs/case | mean score | severity | severity, malicious | severity, benign | running state | hash cited | no hallucination |
|---|---|---|---|---|---|---|---|---|---|
| 14b-digest-prefix | 23 | 3.0 | 0.85 [0.77, 0.92] | 0.72 [0.55, 0.88] | 1.00 [1.00, 1.00] | 0.42 [0.18, 0.67] | 0.96 [0.88, 1.00] | 0.84 [0.74, 0.93] | 1.00, failure rate < 13% |
