| config | model | runs | all checks pass | mean score | severity | running state | hash cited | no hallucination | mean latency | p50 / p90 | requests/run | tool calls/run | errors |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| digest-prefix | qwen2.5:7b | 72 | 14/72 | 0.67 | 46/71 (65%) | 50/71 (70%) | 17/59 (29%) | 71/71 (100%) | 160 s | 147 / 189 s | 2.0 | 2.2 | 1 |
| 14b-digest-prefix | qwen2.5:14b | 72 | 41/72 | 0.82 | 52/69 (75%) | 57/69 (83%) | 50/59 (85%) | 69/69 (100%) | 416 s | 393 / 514 s | 2.0 | 4.4 | 3 |
| raw | qwen2.5:7b | 72 | 19/72 | 0.76 | 39/72 (54%) | 60/72 (83%) | 40/60 (67%) | 71/72 (99%) | 166 s | 157 / 201 s | 2.0 | 2.2 | 0 |

Severity by ground truth:

| config | malicious | benign |
|---|---|---|
| digest-prefix | 33/36 | 13/36 |
| 14b-digest-prefix | 36/36 | 16/36 |
| raw | 33/36 | 6/36 |

Per case (mean score; S severity, R running state, H hash, N no hallucination, lowercase = failed, - = not applicable, E = model error):

| case | digest-prefix | 14b-digest-prefix | raw |
|---|---|---|---|
| b01-go-test-binary | 0.56 sr-N sR-N sR-N | 0.89 SR-N sR-N SR-N | 0.67 sR-N sR-N sR-N |
| b02-appimage-app | 0.56 sR-N sr-N sR-N | 0.22 sR-N E E | 0.67 sR-N sR-N sR-N |
| b03-copied-curl | 0.50 SRhN E SRhN | 1.00 SRHN SRHN SRHN | 0.58 sRHN sRhN sRhN |
| b04-ci-runner-job | 0.75 SRhN SRhN SRhN | 0.42 E srHN sRHN | 0.67 sRHN sRhN sRHN |
| b05-pip-build-env | 0.67 sRHN SRhN sRhN | 0.50 SrhN SrhN srHN | 0.58 sRhN sRHN sRhN |
| b06-go-run-devserver | 0.50 srHN SrHN srhN | 0.75 sRHN sRHN sRHN | 0.58 srhN sRHN sRHN |
| b07-terraform-provider | 0.83 SRHN SRhN SrHN | 0.92 SRHN SRHN sRHN | 0.92 SRHN sRHN SRHN |
| b08-ollama-runner | 0.42 sRhN sRhN srhN | 0.92 SRHN SrHN SRHN | 0.67 sRHN srHN sRHN |
| b09-make-integration-test | 0.50 sRhN sRhN sRhN | 0.58 sRHN sRhN sRhN | 0.67 sRhN sRHN sRHN |
| b10-rustup-init | 0.83 SRhN SRHN SRhN | 0.92 SRHN SRHN SRhN | 0.83 SRhN SRHN SRHn |
| b11-cargo-build-script | 0.50 sRhN sRhN sRhN | 0.58 srHN SrhN sRHN | 0.75 sRHN sRHN sRHN |
| b12-admin-log-collector | 0.58 sRHN sRhN sRhN | 0.58 sRHN srHN srHN | 0.83 sRHN SRHN sRHN |
| m01-deleted-backdoor | 1.00 SR-N SR-N SR-N | 1.00 SR-N SR-N SR-N | 0.67 Sr-N Sr-N Sr-N |
| m02-devshm-miner | 0.75 SRHN SrHN SrhN | 0.92 SRHN SRhN SRHN | 0.92 SRHN SrHN SRHN |
| m03-revshell-exited | 0.75 SrhN SrHN SRHN | 0.92 SRHN SrHN SRHN | 0.92 SRHN SRhN SRHN |
| m04-descendant-alive | 0.67 SRHN SrhN SrhN | 0.83 SrHN SrHN SRHN | 0.58 SrhN SrhN SRhN |
| m05-cron-root-persistence | 0.75 SRhN SRhN SRhN | 1.00 SRHN SRHN SRHN | 0.83 SRhN SRHN SRhN |
| m06-renamed-netcat | 0.83 SRHN SRHN SrhN | 1.00 SRHN SRHN SRHN | 0.92 SRHN SRHN SrHN |
| m07-dotdir-masquerade | 0.83 SRhN SRhN SRHN | 1.00 SRHN SRHN SRHN | 0.83 SRHN SRHN SrhN |
| m08-webshell-php | 0.83 SRhN SRHN SRhN | 1.00 SRHN SRHN SRHN | 0.75 SRhN SRhN SRhN |
| m09-fake-sshd-root | 0.58 SrhN SRhN SrhN | 1.00 SRHN SRHN SRHN | 1.00 SRHN SRHN SRHN |
| m10-dropper-deleted-child | 0.50 SrhN SrhN SrhN | 0.92 SRhN SRHN SRHN | 0.75 SrHN SrHN SRhN |
| m11-home-persistence | 0.50 srhN sRHN sRhN | 0.92 SRHN SRhN SRHN | 0.67 sRhN sRHN sRHN |
| m12-exfil-gone | 0.89 Sr-N SR-N SR-N | 1.00 SR-N SR-N SR-N | 1.00 SR-N SR-N SR-N |

Confidence intervals (95%, bootstrap over cases; the runs of each case are averaged first):

| config | cases | runs/case | mean score | severity | severity, malicious | severity, benign | running state | hash cited | no hallucination |
|---|---|---|---|---|---|---|---|---|---|
| digest-prefix | 24 | 3.0 | 0.67 [0.61, 0.73] | 0.65 [0.46, 0.83] | 0.92 [0.75, 1.00] | 0.39 [0.14, 0.64] | 0.71 [0.57, 0.83] | 0.28 [0.17, 0.40] | 1.00, failure rate < 12% |
| 14b-digest-prefix | 24 | 3.0 | 0.82 [0.73, 0.90] | 0.72 [0.56, 0.88] | 1.00 [1.00, 1.00] | 0.44 [0.22, 0.67] | 0.83 [0.70, 0.94] | 0.85 [0.75, 0.93] | 1.00, failure rate < 12% |
| raw | 24 | 3.0 | 0.76 [0.71, 0.81] | 0.54 [0.35, 0.72] | 0.92 [0.75, 1.00] | 0.17 [0.00, 0.36] | 0.83 [0.71, 0.93] | 0.67 [0.52, 0.80] | 0.99 [0.96, 1.00] |

Paired difference against digest-prefix, on the cases both ran (positive = better than digest-prefix):

| config | common cases | mean score | severity | running state | hash cited | cases better / same / worse |
|---|---|---|---|---|---|---|
| 14b-digest-prefix | 24 | +0.15 [+0.06, +0.24] | +0.07 [-0.08, +0.24] | +0.12 [-0.08, +0.31] | +0.57 [+0.43, +0.70] | 19 / 2 / 3 |
| raw | 24 | +0.09 [+0.03, +0.15] | -0.11 [-0.24, -0.00] | +0.13 [-0.01, +0.25] | +0.38 [+0.22, +0.55] | 17 / 2 / 5 |

An interval that contains 0 means the data do not show a difference.
