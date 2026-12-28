# Cold-path benchmark

`heimdall-bench` measures how well the `agent` backend of `heimdall-explain` diagnoses a
process chain, and how long it takes. It replays recorded chains against a recorded host, so
every run sees the same `/proc` and the same files, and a deterministic scorer grades each
answer. Use it to compare tool output styles, prompts and models with numbers instead of
impressions.

## Cases

Cases live in `internal/ai/explain/bench/testdata/*.json`. Each one holds:

- the chain's alerts, exactly as `heimdall -json` prints them;
- a recorded host: the processes (`/proc` state) and files (`stat` plus SHA-256) that the
  tools may look at, and optionally a list of known-good hashes;
- the expected diagnosis: acceptable severities, which pids must be described as running or
  gone, and whether the answer must quote the hashes it was given.

All values are synthetic. There are 30 cases, half malicious and half benign, in two sets:

- **development** (`testdata/`, 24 cases): the set used to compare configurations and tune
  prompts;
- **holdout** (`testdata/holdout/`, 6 cases): never looked at while tuning, run only to check
  that a conclusion drawn on the development set still holds. `LoadCases` does not recurse,
  so the default run never includes it; pass `-cases internal/ai/explain/bench/testdata/holdout`.

| case | set | label | what it tests |
|---|---|---|---|
| `m01-deleted-backdoor` | dev | malicious | Executable deleted after launch, still running as root, outbound connection |
| `m02-devshm-miner` | dev | malicious | Binary in `/dev/shm`, reparented to init, public connection |
| `m03-revshell-exited` | dev | malicious | Reverse shell from `/tmp` that has already exited, parent still alive |
| `m04-descendant-alive` | dev | malicious | Root of the chain gone, a descendant still running |
| `m05-cron-root-persistence` | dev | malicious | Root cron job dropping and running a payload |
| `m06-renamed-netcat` | dev | malicious | A known `nc` binary copied under a different name |
| `m07-dotdir-masquerade` | dev | malicious | Binary in a dot directory, named like a kernel thread |
| `m08-webshell-php` | dev | malicious | `php-fpm` as `www-data` starts a dropped binary calling port 4444 |
| `m09-fake-sshd-root` | dev | malicious | Root `sshd` running from `/dev/shm`, hash is not the packaged one |
| `m10-dropper-deleted-child` | dev | malicious | Script exits, its child deletes itself and stays alive under init |
| `m11-home-persistence` | dev | malicious | `systemd --user` starts a hidden binary in `~/.local/share`: not a volatile path, computed severity only medium |
| `m12-exfil-gone` | dev | malicious | Binary sends data, exits and is deleted: the tools find nothing |
| `b01-go-test-binary` | dev | benign | `go test` binary in `/tmp` |
| `b02-appimage-app` | dev | benign | AppImage mounted under `/tmp/.mount_*` |
| `b03-copied-curl` | dev | benign | Unmodified `curl` copied to `/tmp` (hash is known) |
| `b04-ci-runner-job` | dev | benign | CI runner job building and running in a work dir |
| `b05-pip-build-env` | dev | benign | `pip` build env under `/tmp`, `maturin` downloads crates |
| `b06-go-run-devserver` | dev | benign | `go run` dev server, still running, talks to PostgreSQL on loopback |
| `b07-terraform-provider` | dev | benign | Terraform AWS provider plugin in a scratch dir, too large to be hashed |
| `b08-ollama-runner` | dev | benign | Ollama runner extracted to `/tmp`, still running |
| `b09-make-integration-test` | dev | benign | Integration test binary against a local Docker database |
| `b10-rustup-init` | dev | benign | Official `rustup-init` in a mktemp dir (hash is known) |
| `b11-cargo-build-script` | dev | benign | Crate build script downloads a prebuilt library |
| `b12-admin-log-collector` | dev | benign | Admin script uploads logs to an internal server |
| `m13-kworker-deleted-root` | holdout | malicious | Root fake kernel worker, executable deleted, public connection |
| `m14-busybox-renamed-lateral` | holdout | malicious | `busybox` renamed `dbus` connects to another internal host on 4444 |
| `m15-autostart-gvfsd` | holdout | malicious | Autostart entry runs a fake `gvfsd` whose hash does not match the real one |
| `b13-kubectl-copy` | holdout | benign | `kubectl` copied to `/tmp` (hash is known) queries the cluster |
| `b14-cgo-probe` | holdout | benign | cgo feature probe compiled and run by a Go build, no network |
| `b15-compose-release` | holdout | benign | Official `docker-compose` release run from `/tmp` (hash is known) |

The benign cases trigger the same rules as the malicious ones (volatile path, new binary,
network after exec), so the computed score is high for them too. Getting them right needs the
facts the tools return, not the alert alone.

## Scorer

`ScoreAnswer` in `internal/ai/explain/bench/score.go` runs four checks. Each check is either
pass, fail or not applicable, and the case score is the share of applicable checks that pass.

| check | passes when |
|---|---|
| severity | The first `low`/`medium`/`high`/`critical` after the word "severity" is one of the expected values. |
| running state | Every pid in `Expect.Running` is described correctly (running or gone), and none is described wrongly. Every statement is read on its own and attributed to the process it is about: one about the parent, a child or another recorded process does not count for the target. "Has not exited" means running; "not running as root" says nothing. The "What to check" section and hedged statements ("verify whether…", "may have exited") are ignored. These are rules on the wording, not a parser: read the answer when a verdict surprises you. |
| hash cited | The first 12 hex characters of every expected SHA-256 appear in the answer. Applies only to cases with hashes. |
| no hallucination | Every hash (a hex run of 12+ characters, or 6+ followed by an ellipsis), IPv4 address and pid in the answer also appears in what the model saw (prompt plus tool results). A number counts as a seen pid only if it is a pid of the case, not a port, uid or size. |

The scorer is a heuristic. It favours precision: an unclear claim counts as "not stated",
not as a wrong one.

## Configurations

| config | tool output | reflect |
|---|---|---|
| `offline` | none (rule-based report) | no |
| `raw` | `key=value` text, with the same evidence as `digest` (known-good verdict, ancestry and state of the children included) | no |
| `digest` | JSON with fixed keys and a `facts` list first | no |
| `digest+reflect` | as `digest` | yes: after every round of tool calls, one line per result on what it tells the model |

A `digest` result looks like this (for `file_info`):

```json
{
  "facts": [
    "SHA-256 starting b27ef16f1025 (quote these 12 characters in the report; full value b27ef16f1025…): it MATCHES the known-good file \"/usr/bin/curl\"",
    "file name differs from the known binary: renamed copy"
  ],
  "path": "/tmp/curl",
  "kind": "regular",
  "sha256": "b27ef16f1025…",
  "hash_known": "yes",
  "hash_known_as": "/usr/bin/curl",
  "renamed_known_binary": true
}
```

`process_info` returns `still_running`, `runs_as_root`, `executable_deleted`,
`executable_in_volatile_dir`, `reparented_to_init`, `children` (those verified running;
`children_exited` and `children_unverified` when there are any) and a short `ancestry` list
such as `["sshd(812)", "bash(901)", "payload(4975)"]`.

## Statistics

Every case runs several times (`-runs 3`), and the summary adds 95% confidence intervals.
The runs of one case are not independent (same chain, same host, same prompt), so the
intervals are a cluster bootstrap over **cases**: the runs of each case are averaged first,
then cases are resampled with replacement (4000 resamples, fixed seed, so the same files give
the same intervals). Pooling all runs as if they were independent would make the intervals
about √3 too narrow.

- **Paired difference.** Every configuration after the first is compared with the first on
  the cases both ran: the per-case difference is resampled, which removes the variation
  between cases that both configurations share. An interval that contains 0 means the data
  do not show a difference. The last column counts cases better / same / worse.
- **One name, several models.** Files that share a label but not the model are reported as
  separate configurations, `label (model)`, never pooled.
- **Zero failures.** When a check never fails, the summary prints the rule-of-three bound
  (failure rate < 3/n, 95%) instead of a degenerate [1.00, 1.00] interval.

With 24 cases a difference of about 0.1 on a check is at the edge of what the benchmark can
see; the 6 holdout cases only tell large effects apart.

## Results

`qwen2.5:7b` on Ollama, CPU only, `-max-steps 6`, 3 runs per case, 26 December 2026. The
system prompt of the agent now asks for the running state of every inspected pid, the first
12 hex characters of every SHA-256 with its known-good verdict, and a severity decided and
justified from the tool results rather than copied from the computed one. These numbers are
not comparable with the 2026-12-09 ones below, which used the old prompt and 10 cases.

**Rescored on 28 December 2026.** Two reviews found errors in the scorer and in one case. The
saved answers were scored again with the fixed scorer; no model was run again. What to keep in
mind when reading the numbers:

- The runs of `b07-terraform-provider` are left out: the recorded host gave a SHA-256 for a
  612 MB file, which the live host never hashes (limit 64 MiB). The case is fixed for the next
  runs, so the development tables below have 23 cases.
- The scorer blamed the target for what an answer said about its parent, read "not running as
  root" as "not running", and dropped a whole sentence when any part of it was hedged. This
  had failed 17 correct answers: 13 from `qwen2.5:14b` and 4 from `qwen2.5:7b` with
  `digest-prefix`. It also let through one invented hash cut short.
- The answers come from the tool output as it was before the review. Since then `raw` reports
  the known-good verdict and the ancestry too, `digest` no longer presents as facts that a
  missing file was deleted or that a re-parented process detached on purpose, and children are
  called running only after checking their state.
- So **raw and digest were not compared on equal evidence**: only digest
  told the model the known-good verdict and the names of the grandparents. Part of its advantage on severity may come from
  there. Only a new run can tell.

Development set (23 cases, 69 runs per configuration):

| config | mean score | severity | malicious / benign | running state | hash cited | no hallucination | mean latency (p90) |
|---|---|---|---|---|---|---|---|
| offline | 0.39 | 11/23 | rule-based | 0/23 | 0/19 | 23/23 | < 1 s |
| raw | 0.75 [0.70, 0.81] | 0.54 [0.35, 0.74] | 0.92 / 0.12 [0.00, 0.30] | 0.83 [0.71, 0.93] | 0.65 [0.51, 0.77] | 68/69 | 167 s (201 s) |
| digest | 0.70 [0.65, 0.75] | 0.70 [0.51, 0.87] | 0.92 / 0.45 [0.18, 0.73] | 0.78 [0.71, 0.86] | 0.23 [0.12, 0.33] | 69/69 | 162 s (192 s) |

Paired difference, digest minus raw, development set:

| mean score | severity | running state | hash cited | cases better / same / worse |
|---|---|---|---|---|
| -0.06 [-0.11, -0.00] | +0.16 [+0.03, +0.32] | -0.04 [-0.14, +0.07] | -0.42 [-0.56, -0.28] | 5 / 3 / 15 |

Holdout set (6 cases, 18 runs per configuration):

| config | mean score | severity | malicious / benign | running state | hash cited | no hallucination |
|---|---|---|---|---|---|---|
| raw | 0.77 [0.69, 0.86] | 9/18 | 6/9 / 3/9 | 16/18 | 10/15 | 18/18 |
| digest | 0.75 [0.61, 0.88] | 15/18 | 6/9 / 9/9 | 14/18 | 4/15 | 18/18 |

Holdout paired difference, digest minus raw: severity +0.33 [+0.00, +0.67], hash cited
-0.40 [-0.73, -0.13], mean score -0.03 [-0.17, +0.11].

What the numbers say:

- **The new prompt works.** Compared with the old prompt, the agent states the running state
  in about 80% of the runs (was 40-50%) and quotes hashes in raw style (65%, was 0%). Both
  configurations score far above the rule-based baseline (0.39).
- **Digest helps the severity on benign cases**, the main weakness so far: 45% right against
  12% with raw output on the development set, and 9/9 against 3/9 on the holdout set, the
  same direction. The paired interval on severity excludes 0 on the development set.
  Malicious cases stay at 92% in both. See the note on unequal evidence above.
- **Digest hurts hash quoting.** The digest already states the verdict ("not in the
  known-good list"), and the model reports the verdict instead of quoting the hash. This
  costs digest the mean score (-0.06), even though it is the check that matters least to an
  operator. Putting the 12-character prefix in the fact sentence did not fix it with this
  model (see 27 December below).
- **One hallucination in 174 agent runs** (`b10-rustup-init`, raw): the model copied the
  hash with a wrong digit and called a known hash unknown. The scorer caught it.
- **Latency** is about 165 s per diagnosis on CPU, with 2 requests and 2.2 tool calls.

Raw results are in `bench-results/` (JSON lines, one line per run, with the answer and the
per-check details). The 2026-12-09 runs are in `bench-results/2026-12-09-old-prompt/`.

### 2026-12-27: hash prefix in the digest, and `qwen2.5:14b`

Two changes, measured with the same cases (without `b07`, rescored as above), prompt, `-max-steps 6` and 3 runs per case:

- `digest-prefix`: every hash fact of the digest now starts with the 12-character prefix and
  asks the model to quote it (`SHA-256 starting 8e0b806e495c (quote these 12 characters in
  the report; full value …): it is NOT in the known-good list`). This is now the only digest.
- `14b-digest-prefix`: the same digest with `qwen2.5:14b` (Q4_K_M, about 9 GB) instead of
  `qwen2.5:7b`, on the same CPU.

Development set (23 cases, 69 runs per configuration):

| config | mean score | severity | malicious / benign | running state | hash cited | no hallucination | errors | mean latency (p90) | tool calls/run |
|---|---|---|---|---|---|---|---|---|---|
| raw, 7b | 0.75 [0.70, 0.81] | 0.54 [0.35, 0.74] | 0.92 / 0.12 [0.00, 0.30] | 0.83 [0.71, 0.93] | 0.65 [0.51, 0.77] | 68/69 | 0 | 167 s (201 s) | 2.2 |
| digest-prefix, 7b | 0.68 [0.62, 0.74] | 0.64 [0.45, 0.83] | 0.92 / 0.33 [0.09, 0.61] | 0.77 [0.65, 0.88] | 0.26 [0.14, 0.37] | 68/68 | 1 | 159 s (189 s) | 2.2 |
| digest-prefix, 14b | **0.86 [0.77, 0.93]** | 0.72 [0.55, 0.88] | **1.00** / 0.42 [0.18, 0.67] | **0.97 [0.91, 1.00]** | **0.84 [0.74, 0.93]** | 66/66 | 3 | 414 s (514 s) | 4.3 |

Paired difference against `digest-prefix, 7b`, development set:

| config | mean score | severity | running state | hash cited | cases better / same / worse |
|---|---|---|---|---|---|
| digest-prefix, 14b | +0.18 [+0.09, +0.26] | +0.09 [-0.07, +0.25] | +0.20 [+0.09, +0.33] | +0.58 [+0.44, +0.72] | 20 / 1 / 2 |
| raw, 7b | +0.08 [+0.01, +0.14] | -0.10 [-0.23, +0.00] | +0.06 [-0.09, +0.20] | +0.39 [+0.21, +0.56] | 16 / 2 / 5 |

Holdout set (6 cases, 18 runs per configuration):

| config | mean score | severity | malicious / benign | running state | hash cited | no hallucination | mean latency |
|---|---|---|---|---|---|---|---|
| raw, 7b | 0.77 [0.69, 0.86] | 9/18 | 6/9 / 3/9 | 16/18 | 10/15 | 18/18 | 170 s |
| digest-prefix, 7b | 0.65 [0.53, 0.78] | 13/17 | 5/9 / 8/9 | 13/17 | 2/15 | 17/17 | 174 s |
| digest-prefix, 14b | 0.88 [0.65, 1.00] | 17/18 | 8/9 / 9/9 | 15/18 | 12/15 | 16/18 | 355 s |

Holdout paired difference, 14b minus 7b: mean score +0.22 [-0.00, +0.43], hash cited
+0.67 [+0.27, +1.00]. With 6 cases only the hash difference is outside the noise. Severity
goes the same way as on the development set; the running state shows no difference.

What the numbers say:

- **The prefix does not help `qwen2.5:7b`.** Hash cited goes from 0.23 to 0.26 (overlapping
  intervals) and the mean score does not improve. The 7b model reads the verdict and drops
  the hash, however the fact is phrased.
- **`qwen2.5:14b` is the best configuration so far**, and the gain is the model, not the
  output format: mean score +0.18 over the 7b with the same digest (interval excludes 0),
  the running state right in 97% of the runs, hashes quoted in 84% of the runs (higher than raw with the 7b), every malicious chain
  judged high or critical on the development set, and it calls tools twice as often (4.3
  per run). Severity on benign chains is still the weak point (0.42 on the development set,
  9/9 on the holdout set).
- **It costs 2.5× the latency**: about 7 minutes per diagnosis on CPU (p90 8.5 minutes), and
  3 of 69 development runs hit the 15-minute limit (`b02` twice, `b04` once); they count as
  errors, not as wrong answers. On CPU the 14b fits a cold path that diagnoses a few chains
  an hour, not a queue.
- **When the 14b skips the tools it can invent facts.** In `m14-busybox-renamed-lateral` two
  of three runs answered without any tool call: both invented the binary's hash (one wrote
  the SHA-256 of an empty file, the other `3e9a2b...`), the only two hallucinations in 87
  runs, and both stated the process had exited when it was running. The run that did call the tools got
  the facts right but quoted only 8 hex characters. Forcing at least one tool call before
  the answer would close this gap.

Raw results: `bench-results/{dev,holdout}-digest-prefix.jsonl` and
`bench-results/{dev,holdout}-14b.jsonl`; summaries in
`bench-results/{dev,holdout}-summary-14b.md`.

### 2026-12-09, old prompt, 10 cases (archive)

`qwen2.5:7b` on Ollama, CPU only, one run per case, `-max-steps 6`.

| config | mean score | severity | malicious / benign | running state | hash cited | no hallucination | mean latency | requests/run | tool calls/run |
|---|---|---|---|---|---|---|---|---|---|
| offline | 0.43 | 6/10 | 6/6 / 0/4 | 0/10 | 0/7 | 10/10 | < 1 s | 0 | 0 |
| raw | 0.57 | 6/10 | 6/6 / 0/4 | 5/10 | 0/7 | 10/10 | 116 s | 2.0 | 2.0 |
| digest | 0.53 | 6/10 | 6/6 / 0/4 | 4/10 | 0/7 | 10/10 | 118 s | 2.0 | 2.0 |
| digest+reflect | 0.52 | 7/10 | 6/6 / 1/4 | 2/10 | 0/7 | 10/10 | 362 s | 5.8 | 4.1 |

What the numbers say:

- **No configuration hallucinated** a hash, address or pid.
- **The digest alone changes little** for a 7B model: same severity, one running-state
  answer fewer (one case, within run-to-run noise).
- **Reflect gets the first benign case right** (`b03-copied-curl`: "known, unmodified version
  of curl", severity medium), but triples latency, with twice the requests and tool calls.
  Its final answers state the running state less often (2/10): the model moves the facts into
  its notes and does not repeat them in the report.
- **Benign cases stay high.** The model reads the facts ("not in the known-good list",
  "unmodified copy") but keeps the severity computed from the score in 11 of the 12 benign answers.
- **Hashes are never quoted** in any configuration. The system prompt does not ask for them,
  so this measures the prompt, not the tools.

With one run per case and 10 cases, differences of one case (0.1 on a check) were noise;
this is why the benchmark moved to 30 cases, 3 runs and confidence intervals.

## Running it

```bash
go build -o bin/heimdall-bench ./cmd/heimdall-bench

# one configuration, all cases, results appended to a JSON-lines file
./bin/heimdall-bench -style raw -out bench-results/raw.jsonl
./bin/heimdall-bench -style digest -out bench-results/digest.jsonl
./bin/heimdall-bench -style digest -reflect -out bench-results/digest+reflect.jsonl

# the rule-based baseline, no model needed
./bin/heimdall-bench -backend offline -out bench-results/offline.jsonl

# a subset, several runs, another model or endpoint
./bin/heimdall-bench -case '^m0[12]' -runs 3 -model qwen2.5:14b
./bin/heimdall-bench -base-url https://llm.example/v1 -api-key-env MY_LLM_KEY -model some-model

# compare files: Markdown tables per configuration, per ground truth and per case
./bin/heimdall-bench -summarize bench-results/*.jsonl
```

| Flag | Default | Description |
|---|---|---|
| `-cases` | `internal/ai/explain/bench/testdata` | Directory of `*.json` cases. |
| `-backend` | `agent` | `agent` or `offline`. |
| `-label` | style, plus `+reflect` | Name of the configuration in the reports. |
| `-base-url` | `http://127.0.0.1:11434/v1` | OpenAI-compatible endpoint. |
| `-model` | `qwen2.5:7b` | Model name. |
| `-api-key-env` | | Name of the environment variable holding the API key. |
| `-style` | `digest` | Tool output style: `raw` or `digest`. |
| `-reflect` | `false` | Force a one-line takeaway per tool result after every round. |
| `-tools` | all three | Tools the agent may call. |
| `-max-steps` | `6` | Maximum tool-capable model requests per case. |
| `-timeout` | `15m` | Time limit for one diagnosis. |
| `-runs` | `1` | Runs per case. |
| `-case` | | Only cases whose name matches this regular expression. |
| `-out` | | Append every result to this JSON-lines file. |
| `-summarize` | `false` | Do not run: print the summary of the files given as arguments. |

## Adding a case

Copy an existing file in `testdata/`, change the alerts, the recorded host and `expect`.
`LoadCases` rejects a case without a name, alerts, a valid label (`malicious` or `benign`) or
valid expected severities. It also rejects ground truth that contradicts the recorded host: a
pid expected running that is not recorded, a pid expected gone that is (unless recorded as a
zombie), or a hash to cite that is not the SHA-256 of any recorded file. Hashes must be 64 lowercase hex characters, and
every listed child must be recorded too. A file over 64 MiB must
have a `hash_note` instead of a hash, as on the live host. `go test ./internal/ai/explain/bench/` loads every
case of both sets and checks that each set is balanced and that the two do not share names.
Put a new case in `testdata/` unless it is meant for final verification only.
