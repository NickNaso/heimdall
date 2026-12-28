| config | model | runs | all checks pass | mean score | severity | running state | hash cited | no hallucination | mean latency | p50 / p90 | requests/run | tool calls/run | errors |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| digest-prefix | qwen2.5:7b | 69 | 13/69 | 0.68 | 43/68 (63%) | 52/68 (76%) | 15/56 (27%) | 68/68 (100%) | 159 s | 146 / 189 s | 2.0 | 2.2 | 1 |
| 14b-digest-prefix | qwen2.5:14b | 69 | 41/69 | 0.86 | 50/66 (76%) | 64/66 (97%) | 47/56 (84%) | 66/66 (100%) | 414 s | 385 / 514 s | 2.0 | 4.3 | 3 |
| raw | qwen2.5:7b | 69 | 17/69 | 0.75 | 37/69 (54%) | 57/69 (83%) | 37/57 (65%) | 68/69 (99%) | 167 s | 157 / 201 s | 2.0 | 2.2 | 0 |

Severity by ground truth:

| config | malicious | benign |
|---|---|---|
| digest-prefix | 33/36 | 10/33 |
| 14b-digest-prefix | 36/36 | 14/33 |
| raw | 33/36 | 4/33 |

Per case (mean score; S severity, R running state, H hash, N no hallucination, lowercase = failed, - = not applicable, E = model error):

| case | digest-prefix | 14b-digest-prefix | raw |
|---|---|---|---|
| b01-go-test-binary | 0.56 sr-N sR-N sR-N | 0.89 SR-N sR-N SR-N | 0.67 sR-N sR-N sR-N |
| b02-appimage-app | 0.56 sR-N sr-N sR-N | 0.22 sR-N E E | 0.67 sR-N sR-N sR-N |
| b03-copied-curl | 0.50 SRhN E SRhN | 1.00 SRHN SRHN SRHN | 0.58 sRHN sRhN sRhN |
| b04-ci-runner-job | 0.75 SRhN SRhN SRhN | 0.50 E sRHN sRHN | 0.67 sRHN sRhN sRHN |
| b05-pip-build-env | 0.67 sRHN SRhN sRhN | 0.75 SRhN SRhN sRHN | 0.58 sRhN sRHN sRhN |
| b06-go-run-devserver | 0.50 srHN SrHN srhN | 0.75 sRHN sRHN sRHN | 0.58 srhN sRHN sRHN |
| b08-ollama-runner | 0.42 sRhN sRhN srhN | 1.00 SRHN SRHN SRHN | 0.67 sRHN srHN sRHN |
| b09-make-integration-test | 0.50 sRhN sRhN sRhN | 0.58 sRHN sRhN sRhN | 0.67 sRhN sRHN sRHN |
| b10-rustup-init | 0.83 SRhN SRHN SRhN | 0.92 SRHN SRHN SRhN | 0.83 SRhN SRHN SRHn |
| b11-cargo-build-script | 0.50 sRhN sRhN sRhN | 0.75 sRHN SRhN sRHN | 0.75 sRHN sRHN sRHN |
| b12-admin-log-collector | 0.58 sRHN sRhN sRhN | 0.75 sRHN sRHN sRHN | 0.83 sRHN SRHN sRHN |
| m01-deleted-backdoor | 1.00 SR-N SR-N SR-N | 1.00 SR-N SR-N SR-N | 0.67 Sr-N Sr-N Sr-N |
| m02-devshm-miner | 0.75 SRHN SrHN SrhN | 0.92 SRHN SRhN SRHN | 0.92 SRHN SrHN SRHN |
| m03-revshell-exited | 0.75 SrhN SrHN SRHN | 1.00 SRHN SRHN SRHN | 0.92 SRHN SRhN SRHN |
| m04-descendant-alive | 0.75 SRHN SrhN SRhN | 0.83 SrHN SrHN SRHN | 0.58 SrhN SrhN SRhN |
| m05-cron-root-persistence | 0.75 SRhN SRhN SRhN | 1.00 SRHN SRHN SRHN | 0.83 SRhN SRHN SRhN |
| m06-renamed-netcat | 0.83 SRHN SRHN SrhN | 1.00 SRHN SRHN SRHN | 0.92 SRHN SRHN SrHN |
| m07-dotdir-masquerade | 0.83 SRhN SRhN SRHN | 1.00 SRHN SRHN SRHN | 0.83 SRHN SRHN SrhN |
| m08-webshell-php | 0.83 SRhN SRHN SRhN | 1.00 SRHN SRHN SRHN | 0.75 SRhN SRhN SRhN |
| m09-fake-sshd-root | 0.58 SrhN SRhN SrhN | 1.00 SRHN SRHN SRHN | 1.00 SRHN SRHN SRHN |
| m10-dropper-deleted-child | 0.67 SrhN SRhN SRhN | 0.92 SRhN SRHN SRHN | 0.75 SrHN SrHN SRhN |
| m11-home-persistence | 0.58 sRhN sRHN sRhN | 0.92 SRHN SRhN SRHN | 0.67 sRhN sRHN sRHN |
| m12-exfil-gone | 0.89 Sr-N SR-N SR-N | 1.00 SR-N SR-N SR-N | 1.00 SR-N SR-N SR-N |

Confidence intervals (95%, bootstrap over cases; the runs of each case are averaged first):

| config | cases | runs/case | mean score | severity | severity, malicious | severity, benign | running state | hash cited | no hallucination |
|---|---|---|---|---|---|---|---|---|---|
| digest-prefix | 23 | 3.0 | 0.68 [0.62, 0.74] | 0.64 [0.45, 0.83] | 0.92 [0.75, 1.00] | 0.33 [0.09, 0.61] | 0.77 [0.65, 0.88] | 0.26 [0.14, 0.37] | 1.00, failure rate < 13% |
| 14b-digest-prefix | 23 | 3.0 | 0.86 [0.77, 0.93] | 0.72 [0.55, 0.88] | 1.00 [1.00, 1.00] | 0.42 [0.18, 0.67] | 0.97 [0.91, 1.00] | 0.84 [0.74, 0.93] | 1.00, failure rate < 13% |
| raw | 23 | 3.0 | 0.75 [0.70, 0.81] | 0.54 [0.35, 0.74] | 0.92 [0.75, 1.00] | 0.12 [0.00, 0.30] | 0.83 [0.71, 0.93] | 0.65 [0.51, 0.77] | 0.99 [0.96, 1.00] |

Paired difference against digest-prefix, on the cases both ran (positive = better than digest-prefix):

| config | common cases | mean score | severity | running state | hash cited | cases better / same / worse |
|---|---|---|---|---|---|---|
| 14b-digest-prefix | 23 | +0.18 [+0.09, +0.26] | +0.09 [-0.07, +0.25] | +0.20 [+0.09, +0.33] | +0.58 [+0.44, +0.72] | 20 / 1 / 2 |
| raw | 23 | +0.08 [+0.01, +0.14] | -0.10 [-0.23, +0.00] | +0.06 [-0.09, +0.20] | +0.39 [+0.21, +0.56] | 16 / 2 / 5 |

An interval that contains 0 means the data do not show a difference.
