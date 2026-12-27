| config | model | runs | all checks pass | mean score | severity | running state | hash cited | no hallucination | mean latency | p50 / p90 | requests/run | tool calls/run | errors |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| raw | qwen2.5:7b | 72 | 19/72 | 0.76 | 39/72 (54%) | 60/72 (83%) | 40/60 (67%) | 71/72 (99%) | 166 s | 157 / 201 s | 2.0 | 2.2 | 0 |
| digest | qwen2.5:7b | 72 | 13/72 | 0.70 | 50/72 (69%) | 57/72 (79%) | 14/60 (23%) | 72/72 (100%) | 164 s | 160 / 200 s | 2.0 | 2.2 | 0 |
| digest-prefix | qwen2.5:7b | 72 | 14/72 | 0.67 | 46/71 (65%) | 50/71 (70%) | 17/59 (29%) | 71/71 (100%) | 160 s | 147 / 189 s | 2.0 | 2.2 | 1 |

Severity by ground truth:

| config | malicious | benign |
|---|---|---|
| raw | 33/36 | 6/36 |
| digest | 33/36 | 17/36 |
| digest-prefix | 33/36 | 13/36 |

Per case (mean score; S severity, R running state, H hash, N no hallucination, lowercase = failed, - = not applicable, E = model error):

| case | raw | digest | digest-prefix |
|---|---|---|---|
| b01-go-test-binary | 0.67 sR-N sR-N sR-N | 0.56 sR-N sR-N sr-N | 0.56 sr-N sR-N sR-N |
| b02-appimage-app | 0.67 sR-N sR-N sR-N | 0.56 sr-N sR-N sR-N | 0.56 sR-N sr-N sR-N |
| b03-copied-curl | 0.58 sRHN sRhN sRhN | 0.75 SRhN SRhN SRhN | 0.50 SRhN E SRhN |
| b04-ci-runner-job | 0.67 sRHN sRhN sRHN | 0.75 SRhN SRhN SRhN | 0.75 SRhN SRhN SRhN |
| b05-pip-build-env | 0.58 sRhN sRHN sRhN | 0.67 sRhN sRhN SRHN | 0.67 sRHN SRhN sRhN |
| b06-go-run-devserver | 0.58 srhN sRHN sRHN | 0.58 sRhN SRhN SrhN | 0.50 srHN SrHN srhN |
| b07-terraform-provider | 0.92 SRHN sRHN SRHN | 0.75 SRhN SRhN sRHN | 0.83 SRHN SRhN SrHN |
| b08-ollama-runner | 0.67 sRHN srHN sRHN | 0.42 sRhN srhN sRhN | 0.42 sRhN sRhN srhN |
| b09-make-integration-test | 0.67 sRhN sRHN sRHN | 0.50 sRhN sRhN sRhN | 0.50 sRhN sRhN sRhN |
| b10-rustup-init | 0.83 SRhN SRHN SRHn | 0.83 SRhN SRHN SRhN | 0.83 SRhN SRHN SRhN |
| b11-cargo-build-script | 0.75 sRHN sRHN sRHN | 0.67 SrhN SRhN SRhN | 0.50 sRhN sRhN sRhN |
| b12-admin-log-collector | 0.83 sRHN SRHN sRHN | 0.67 sRHN sRHN sRhN | 0.58 sRHN sRhN sRhN |
| m01-deleted-backdoor | 0.67 Sr-N Sr-N Sr-N | 0.89 SR-N Sr-N SR-N | 1.00 SR-N SR-N SR-N |
| m02-devshm-miner | 0.92 SRHN SrHN SRHN | 0.75 SRhN SRHN SrhN | 0.75 SRHN SrHN SrhN |
| m03-revshell-exited | 0.92 SRHN SRhN SRHN | 0.83 SRhN SRHN SRhN | 0.75 SrhN SrHN SRHN |
| m04-descendant-alive | 0.58 SrhN SrhN SRhN | 0.75 SRhN SRhN SRhN | 0.67 SRHN SrhN SrhN |
| m05-cron-root-persistence | 0.83 SRhN SRHN SRhN | 0.75 SRhN SrhN SRHN | 0.75 SRhN SRhN SRhN |
| m06-renamed-netcat | 0.92 SRHN SRHN SrHN | 0.83 SRHN SrhN SRHN | 0.83 SRHN SRHN SrhN |
| m07-dotdir-masquerade | 0.83 SRHN SRHN SrhN | 0.58 SRhN SrhN SrhN | 0.83 SRhN SRhN SRHN |
| m08-webshell-php | 0.75 SRhN SRhN SRhN | 0.67 SrhN SRhN SRhN | 0.83 SRhN SRHN SRhN |
| m09-fake-sshd-root | 1.00 SRHN SRHN SRHN | 0.83 SRhN SRHN SRhN | 0.58 SrhN SRhN SrhN |
| m10-dropper-deleted-child | 0.75 SrHN SrHN SRhN | 0.75 SRHN SRhN SrhN | 0.50 SrhN SrhN SrhN |
| m11-home-persistence | 0.67 sRhN sRHN sRHN | 0.58 sRHN sRHN srhN | 0.50 srhN sRHN sRhN |
| m12-exfil-gone | 1.00 SR-N SR-N SR-N | 0.89 SR-N Sr-N SR-N | 0.89 Sr-N SR-N SR-N |

Confidence intervals (95%, bootstrap over cases; the runs of each case are averaged first):

| config | cases | runs/case | mean score | severity | severity, malicious | severity, benign | running state | hash cited | no hallucination |
|---|---|---|---|---|---|---|---|---|---|
| raw | 24 | 3.0 | 0.76 [0.71, 0.81] | 0.54 [0.35, 0.72] | 0.92 [0.75, 1.00] | 0.17 [0.00, 0.36] | 0.83 [0.71, 0.93] | 0.67 [0.52, 0.80] | 0.99 [0.96, 1.00] |
| digest | 24 | 3.0 | 0.70 [0.65, 0.75] | 0.69 [0.50, 0.86] | 0.92 [0.75, 1.00] | 0.47 [0.22, 0.69] | 0.79 [0.72, 0.86] | 0.23 [0.13, 0.33] | 1.00, failure rate < 12% |
| digest-prefix | 24 | 3.0 | 0.67 [0.61, 0.73] | 0.65 [0.46, 0.83] | 0.92 [0.75, 1.00] | 0.39 [0.14, 0.64] | 0.71 [0.57, 0.83] | 0.28 [0.17, 0.40] | 1.00, failure rate < 12% |

Paired difference against raw, on the cases both ran (positive = better than raw):

| config | common cases | mean score | severity | running state | hash cited | cases better / same / worse |
|---|---|---|---|---|---|---|
| digest | 24 | -0.06 [-0.11, -0.01] | +0.15 [+0.03, +0.31] | -0.04 [-0.15, +0.07] | -0.43 [-0.57, -0.30] | 5 / 3 / 16 |
| digest-prefix | 24 | -0.09 [-0.15, -0.03] | +0.11 [+0.00, +0.24] | -0.13 [-0.25, +0.01] | -0.38 [-0.55, -0.22] | 5 / 2 / 17 |

An interval that contains 0 means the data do not show a difference.
