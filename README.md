<p align="center">
  <img src="docs/assets/heimdall.webp" alt="Heimdall logo" width="640">
</p>

<h1 align="center">Heimdall</h1>

<p align="center">
  <b>An AI-assisted observer for the Linux kernel.</b><br>
  eBPF sensors (C, CO-RE) · a zero-allocation Go pipeline · statistical anomaly detection · LLM-powered incident diagnosis
</p>

---

Heimdall watches what happens on a Linux host from inside the kernel, learns what
"normal" looks like, and flags the moments that are not. When a suspicious chain of
events appears (an unknown binary dropped in `/tmp` that spawns `curl` and phones
home), Heimdall links every step back to its root process and can ask a language
model to investigate and explain it.

```
ALERT novel_exec    score=4.0   bash → payload /tmp/payload [new binary, volatile path, new lineage] (pid=6644 ppid=6592 uid=0)
ALERT novel_exec    score=3.0   payload → curl /usr/bin/curl [new lineage, descendant of anomalous exec] ← root pid=6644 /tmp/payload (pid=6645 ppid=6644 uid=0)
ALERT novel_connect score=7.0   curl → 127.0.0.1:4444 [new destination port, after anomalous exec] ← exec root pid=6644 /tmp/payload [new binary, volatile path, new lineage] (pid=6645 uid=0)
```

> [!NOTE]
> Heimdall is an early-stage project. The sensors, the detection pipeline and the
> diagnosis worker work end to end and are tested, but interfaces and output formats
> may still change.

## Contents

- [Highlights](#highlights)
- [Architecture](#architecture)
- [Requirements](#requirements)
- [Quick start](#quick-start)
- [Usage](#usage)
- [How detection works](#how-detection-works)
- [Diagnosis with `heimdall-explain`](#diagnosis-with-heimdall-explain)
- [Security model](#security-model)
- [Project layout](#project-layout)
- [Development](#development)
- [Versioning and releases](#versioning-and-releases)
- [Known limitations](#known-limitations)
- [Roadmap](#roadmap)

## Highlights

- **Kernel sensors in eBPF, compiled once, run everywhere (CO-RE).** No kernel modules,
  no kernel headers on the target, only BTF. Programs are verified by the kernel before
  they load, so a bug cannot crash the host.
- **Stable hook points.** Tracepoints and BTF-typed tracepoints only; no kprobes.
- **Filtering in the kernel.** Only outgoing TCP connections (`SYN_SENT`) ever reach user
  space; process lineage tracking lives entirely in a kernel map.
- **A Go pipeline built for throughput.** One reused ring-buffer record, no allocation per
  event on the hot path, bounded queues with explicit drop counters at every stage.
- **Explainable detection.** Every alert lists the signals that fired and a score you can
  reason about: no black box on the hot path.
- **Process-chain correlation.** A suspicious process is marked in the kernel, and the mark
  follows its children, so a payload that delegates work to `curl` or `sh` is still caught.
- **Decoupled AI diagnosis.** A separate, unprivileged worker turns alert chains into
  readable reports, using rules, a local LLM (Ollama) or an agent that investigates with
  read-only tools. A slow model can never slow down the sensor.
- **Single static binaries.** `CGO_ENABLED=0`, eBPF bytecode embedded with `bpf2go`.

## Architecture

```mermaid
flowchart LR
    subgraph Kernel["Linux kernel (eBPF, CO-RE)"]
        EXEC["tracepoint<br/>sched_process_exec"]
        CONN["tracepoint<br/>sock/inet_sock_set_state<br/>(TCP → SYN_SENT only)"]
        FORK["tp_btf<br/>sched_process_fork"]
        EXIT["tracepoint<br/>sched_process_exit"]
        TAINT[("tainted<br/>LRU hash<br/>pid → root")]
        RB[("ring buffer<br/>4 MiB")]
        EXEC --> RB
        CONN --> RB
        FORK -- "propagate mark<br/>to child" --> TAINT
        EXIT -- "clear" --> TAINT
        TAINT -. "root_pid" .-> EXEC
        TAINT -. "root_pid" .-> CONN
    end

    subgraph Hot["heimdall (privileged, hot path)"]
        SRC["Source<br/>zero-alloc decode<br/>bounded channel"]
        AN["Analyzer<br/>windows · EWMA baseline<br/>novelty · correlation"]
        OUT["stdout<br/>text or JSON lines"]
        SRC --> AN --> OUT
    end

    subgraph Cold["heimdall-explain (unprivileged, cold path)"]
        COL["Collector<br/>groups alerts by chain"]
        EXP{"backend"}
        OFF["offline<br/>rules"]
        OLL["ollama<br/>static prompt"]
        AG["agent<br/>tool-calling loop"]
        COL --> EXP
        EXP --> OFF
        EXP --> OLL
        EXP --> AG
    end

    RB --> SRC
    AN -- "taint(pid)" --> TAINT
    OUT -- "pipe: -json" --> COL
    AG <--> LLM["OpenAI-compatible LLM<br/>(e.g. Ollama /v1)"]
    OLL <--> LLM
```

The system is split along the two speeds it has to run at:

| | Hot path: `heimdall` | Cold path: `heimdall-explain` |
|---|---|---|
| Job | capture, aggregate, score, alert | group, investigate, explain |
| Privileges | root (loads eBPF) | none |
| Latency budget | microseconds per event | seconds to minutes per chain |
| Models | deterministic statistics in pure Go | rules, local or remote LLMs |
| Dependencies | `cilium/ebpf` only | standard library only |

They talk through a plain pipe of JSON lines. The reader in `heimdall-explain` never
blocks, so the pipe always drains and the sensor never feels backpressure from the model.

## Requirements

Heimdall runs on Linux. On Windows, use WSL2 (tested on Ubuntu 24.04 with the 6.x
Microsoft kernel) or a Linux VM.

| Requirement | Why |
|---|---|
| Linux kernel ≥ 5.8 | `BPF_MAP_TYPE_RINGBUF`, `bpf_ktime_get_boot_ns` (5.5+ for `tp_btf`) |
| BTF at `/sys/kernel/btf/vmlinux` | CO-RE relocations and `vmlinux.h` generation |
| `clang`, `llvm`, `libbpf-dev`, `bpftool`, `make` | building the eBPF programs |
| Go ≥ 1.25 (1.27 recommended) | building the user-space binaries |
| Optional: [Ollama](https://ollama.com) | LLM-based diagnosis (`ollama` and `agent` backends) |

### Setting up WSL2 (Ubuntu 24.04)

From an administrator PowerShell (a reboot may be required):

```powershell
wsl --install -d Ubuntu-24.04
```

Inside Ubuntu:

```bash
sudo apt update
sudo apt install -y clang llvm libbpf-dev make linux-tools-common linux-tools-generic
# Go: the apt package is too old; install the official tarball from https://go.dev/dl
```

> [!TIP]
> On WSL, `/usr/sbin/bpftool` is a wrapper that refuses the Microsoft kernel. The
> Makefile uses the real binary under `/usr/lib/linux-tools/*/bpftool` automatically.

### Optional: a local LLM with Ollama

```bash
sudo apt install -y zstd
curl -fsSL https://ollama.com/install.sh -o ollama-install.sh && sh ollama-install.sh
ollama pull qwen2.5:7b        # ~4.7 GB, good at tool calling; llama3.2:3b for a lighter start
```

Keep Ollama bound to `127.0.0.1` (the default). Do not set `OLLAMA_HOST=0.0.0.0`.

## Quick start

```bash
git clone <this repository> heimdall && cd heimdall
make check-env      # kernel, BTF, clang, bpftool, libbpf headers, Go
make build          # vmlinux.h → bpf2go → bin/heimdall + bin/heimdall-explain
sudo ./bin/heimdall # live events and alerts; Ctrl+C detaches every probe
```

Watch only the alerts and get a diagnosis for each suspicious chain:

```bash
sudo ./bin/heimdall -json | ./bin/heimdall-explain                       # rule-based report
sudo ./bin/heimdall -json | ./bin/heimdall-explain -backend agent        # LLM investigates with tools
```

On exit, `heimdall` prints its counters so you always know what was lost and where:

```
INFO detached received=155 dropped_userspace=0 dropped_kernel=0 malformed=0 alerts=4 taint_errors_user=0 taint_errors_kernel=0
```

## Usage

### `heimdall`: the sensor

```bash
sudo ./bin/heimdall [flags]
```

| Flag | Default | Description |
|---|---|---|
| `-window` | `10s` | Length of the aggregation window. |
| `-learn` | `5m` | Initial learning period: binaries, parent→child pairs and destination ports seen during it are considered normal. |
| `-z` | `4` | Minimum z-score for a `rate_spike`. |
| `-alpha` | `0.05` | EWMA weight per window, in (0, 1]. Higher adapts faster. |
| `-warmup` | `6` | Windows a key must be observed before it can raise a `rate_spike`. |
| `-correlate` | `2m` | How long a `novel_exec` stays open for correlating later events in its chain. |
| `-max-novel` | `65536` | Entries remembered per novelty set (binaries, lineages, ports). Past it the oldest are evicted and alert again if seen; the first eviction of each set raises `sensor_degraded`. |
| `-queue` | `4096` | Capacity of the event channel; when full, events are dropped and counted. |
| `-quiet` | `false` | Print alerts only, not every event. |
| `-json` | `false` | Print alerts only, one JSON object per line (implies `-quiet`; logs go to stderr). |
| `-v` | `false` | Debug logs, including per-window statistics. |

### `heimdall-explain`: the diagnosis worker

```bash
./bin/heimdall-explain [flags]          # reads JSON lines from stdin by default
```

| Flag | Default | Description |
|---|---|---|
| `-in` | `-` | Input file of JSON-line alerts (`-` is stdin). |
| `-backend` | `offline` | `offline` (rules), `ollama` (LLM, static prompt) or `agent` (LLM with read-only tools). |
| `-model` | `qwen2.5:7b` | Model name for `ollama` and `agent`. |
| `-ollama-url` | `http://127.0.0.1:11434` | Ollama API (`ollama` backend). |
| `-base-url` | `http://127.0.0.1:11434/v1` | OpenAI-compatible endpoint (`agent` backend). |
| `-api-key-env` | | Name of the environment variable holding the API key. The key itself never goes on the command line. |
| `-tools` | `chain_alerts,process_info,file_info` | Tools the agent may call, comma-separated. Empty means none. |
| `-max-steps` | `6` | Maximum model requests per chain; on the last one no tools are offered. |
| `-tool-output` | `digest` | How tool results reach the model: `digest` (JSON with fixed keys and a list of facts) or `raw` (`key=value` text). |
| `-reflect` | `false` | After every round of tool calls, make the model state in one line what each result tells it. One extra request per round. |
| `-known-hashes` | | File of known-good SHA-256 in `sha256sum` format; `file_info` then says whether a hash is known, and whether a file is a renamed copy of a known binary. |
| `-tool-timeout` | `5s` | Time limit for a single tool execution. |
| `-timeout` | `2m` | Time limit for one diagnosis. |
| `-fallback` | `true` | If the model fails, print the rule-based report instead. |
| `-settle` | `5s` | Quiet time after a chain's last alert before it is explained. |
| `-min-score` | `5` | Minimum chain score worth explaining. |
| `-queue` | `1024` | Alerts waiting to be grouped; beyond it they are dropped and counted. |

### Make targets

| Target | What it does |
|---|---|
| `make check-env` | Checks kernel, BTF, clang, bpftool, libbpf headers and Go. |
| `make vmlinux` | Dumps `bpf/vmlinux.h` from the running kernel's BTF (atomically). |
| `make generate` | Runs `bpf2go` to compile the eBPF programs and generate Go bindings. |
| `make build` | Builds `bin/heimdall` and `bin/heimdall-explain` as static binaries. |
| `make test` | Generates the eBPF bindings and runs `go test ./...`. |
| `make dist` | Builds release archives for linux/amd64 and linux/arm64 into `dist/`, with `SHA256SUMS`. |
| `make version` | Prints the version that a build would embed (`git describe`). |
| `make run` | Builds and runs `sudo ./bin/heimdall`. |
| `make clean` | Removes binaries and generated files. |

## How detection works

### Sensors

| Program | Hook | Emits |
|---|---|---|
| `handle_exec` | `tracepoint/sched/sched_process_exec` | `exec_event` (328 B): pid, ppid, uid, gid, cgroup, comm, parent comm, filename, chain root |
| `handle_sock_state` | `tracepoint/sock/inet_sock_set_state` | `connect_event` (72 B): only TCP transitions to `SYN_SENT`, IPv4 and IPv6 |
| `handle_fork` | `tp_btf/sched_process_fork` | nothing; propagates the chain mark from parent to child process (not to threads) |
| `handle_exit` | `tracepoint/sched/sched_process_exit` | nothing; removes the process from the chain map |

Every record in the ring buffer starts with a `__u32 kind`, so one buffer carries every
event type. Structs have explicit padding and are generated for Go by `bpf2go`, so the
kernel and user-space layouts cannot drift apart.

### Alerts

| Alert | Fires when | Score |
|---|---|---|
| `rate_spike` | A (program, uid) pair launches far more processes in a window than its EWMA baseline: count ≥ mean + `z`·σ | z-score |
| `novel_exec` | A single exec turns on at least one novelty signal. All signals of the same exec are merged into one alert. | sum of signal weights |
| `novel_connect` | An outgoing TCP connection turns on at least one signal. If its chain has an open `novel_exec`, it inherits that score. | signal weights + root's score |
| `sensor_degraded` | A novelty set filled up and started evicting, also during learning. Detection keeps working (evicted entries alert again), but someone may be flooding the sensor to hide a payload. Once per set. | 9 |

### Signals

| Signal (printed label) | JSON name | Meaning | Weight |
|---|---|---|---|
| new binary | `new_binary` | Executable never seen after the learning period | 1 |
| volatile path | `suspicious_path` | The new binary lives in `/tmp`, `/var/tmp`, `/dev/shm`, `/run/user`, an fd or a memfd | 2 |
| new lineage | `new_lineage` | Parent→child pair never seen (for example `nginx → sh`) | 1 |
| new destination port | `new_dest_port` | The program connects to a port it never used | 1 |
| after anomalous exec | `after_novel_exec` | The process, or the root of its chain, had a `novel_exec` within `-correlate`; consumed once per chain | 2 |
| descendant of anomalous exec | `descendant` | An exec inside a chain whose root had a recent `novel_exec` | 2 |

A path only counts as volatile when the binary is also new, so a build tool that has
always run from `/tmp` during learning stays quiet.

### Process chains

```mermaid
sequenceDiagram
    participant K as Kernel (eBPF)
    participant H as heimdall
    participant M as tainted map
    K->>H: exec /tmp/payload (pid 1432)
    H->>H: novel_exec, score 4
    H->>M: taint(1432)
    K->>M: fork 1432 → 1433: copy root to child
    K->>H: exec /usr/bin/curl (pid 1433, root_pid 1432)
    H->>H: novel_exec [descendant], linked to root 1432
    K->>H: connect 127.0.0.1:4444 (pid 1433, root_pid 1432)
    H->>H: novel_connect, score 1 + 2 + 4 = 7
    K->>M: exit: remove entry
```

### Memory bounds

Everything is capped and every overflow is counted, never silent. The novelty sets fail loud:
when full they forget their oldest entries instead of refusing new ones, so a flood can cause extra
alerts but can never make a new binary, lineage or port look known. Evictions are logged as warnings.


| Structure | Limit |
|---|---|
| Ring buffer | 4 MiB (drops counted per CPU in the kernel) |
| Event channel | `-queue` (4096) |
| Rate baselines | 16,384 keys |
| Novelty sets (binaries, lineages, ports) | `-max-novel` (65,536) entries each, two-generation eviction |
| Open chains for correlation | 4,096 |
| Tainted processes (kernel) | 8,192, LRU eviction |

## Diagnosis with `heimdall-explain`

`heimdall -json` writes one alert per line using a stable schema (`internal/alert`):

```json
{"time":"2026-12-08T10:51:26.835Z","kind":"novel_exec","score":4,"signals":["new_binary","suspicious_path","new_lineage"],"pid":4568,"ppid":4415,"uid":0,"parent":"bash","comm":"payload","path":"/tmp/payload","message":"..."}
```

`heimdall-explain` groups alerts by chain (`root_pid`). Once a chain has been quiet for
`-settle` and its highest score reaches `-min-score`, it is explained by the selected
backend. `rate_spike` alerts belong to no chain and are not explained.

| Backend | Where data goes | What you get |
|---|---|---|
| `offline` (default) | nowhere | A deterministic report: the sequence of events, severity, and concrete commands to verify. |
| `ollama` | the local Ollama API | A natural-language diagnosis from a static prompt. |
| `agent` | wherever `-base-url` points (local Ollama by default) | The model investigates with read-only tools before answering. |

If a model fails or times out, the rule-based report is printed instead (`-fallback`).

Example of an `offline` report for the payload chain above:

```
=== Chain pid 6644 · severity high · score 7.0 · 3 alerts · offline ===
| What happened: chain rooted at pid 6644, 3 alerts.
|   - bash executed /tmp/payload (pid 6644) [new binary, volatile path, new lineage]
|   - payload executed /usr/bin/curl (pid 6645) [new lineage, descendant of anomalous exec]
|   - curl (pid 6645) connected to 127.0.0.1:4444 [new destination port, after anomalous exec]
| Severity: high (highest score 7.0).
| What to check:
|   - chain processes still running: ps -o pid,ppid,user,lstart,cmd --ppid 6644 -p 6644
|   - origin and fingerprint of the binary: ls -la -- '/tmp/payload' && sha256sum -- '/tmp/payload'
|   - origin and fingerprint of the binary: ls -la -- '/usr/bin/curl' && sha256sum -- '/usr/bin/curl'
|   - connections to 127.0.0.1:4444: ss -tnp | grep -F -- '127.0.0.1:4444'
| Possible false positives: installers or builds that run freshly compiled or downloaded temporary binaries.
```

Severity is derived from the chain's highest score: `low` (< 5), `medium` (≥ 5), `high` (≥ 7),
`critical` (≥ 9). LLM backends are asked to answer in English with the same four sections.

### The `agent` backend

A tool-calling loop written in-house on top of `net/http`, against any OpenAI-compatible
`/chat/completions` endpoint (Ollama, vLLM, LM Studio and others). No framework, no new
dependencies, and every limit is explicit.

| Tool | Returns | Scope |
|---|---|---|
| `chain_alerts` | The chain's full alerts | No I/O |
| `process_info` | Whether the process is alive, name, uid, command line, executable, children with their state, ancestry (from `/proc`) | Only processes in the chain and direct children of chain members; never the other children of the root's parent |
| `file_info` | Type, permissions, owner, size, mtime, SHA-256 | Only paths named in the chain; never file contents; symlinks are not followed; hashes up to 64 MiB |

```bash
./bin/heimdall-explain -backend agent -model qwen2.5:7b                       # local Ollama, all tools
./bin/heimdall-explain -backend agent -tools chain_alerts,file_info           # smaller allowlist
./bin/heimdall-explain -backend agent -base-url https://llm.example/v1 -api-key-env MY_LLM_KEY
```

By default tools return pre-digested facts in a fixed schema (`-tool-output digest`):
`process_info` says `still_running`, `runs_as_root`, `executable_deleted`,
`reparented_to_init` and gives the ancestry as a short list such as
`["sshd(812)", "bash(901)", "payload(4975)"]`; `file_info` says `hash_known` (with
`-known-hashes`) and `renamed_known_binary`. Each result starts with a `facts` list, so the
conclusions survive truncation.

```bash
sha256sum /usr/bin/* /usr/sbin/* > known.txt
./bin/heimdall-explain -backend agent -known-hashes known.txt -reflect
```

Example of an investigation, logged to stderr:

```
INFO agent investigation chain=4975 steps=2 tool_calls=[process_info({"pid":4975}) file_info({"path":"/usr/bin/nohup"}) file_info({"path":"/tmp/payload"})]
```

> [!NOTE]
> Small local models need explicit instructions to use tools, which the system prompt
> provides. On CPU, `qwen2.5:7b` takes about 2–3 minutes per investigation and uses tool
> results only partially; larger or remote models give richer diagnoses.

### Benchmark

`heimdall-bench` replays 30 recorded chains (half malicious, half benign; 24 for
development, 6 held out for final verification) against a recorded host and scores each
answer on severity, running state, quoted hashes and hallucinated facts, with latency per
run. With several runs per case the summary adds 95% confidence intervals, bootstrapped over
cases, and a paired comparison between configurations. With `qwen2.5:7b` the digest output
judges benign chains better than raw output (45% against 12%), but quotes hashes less often.
`qwen2.5:14b` with the digest is the best configuration so far (mean score 0.86 against 0.68
for the 7b with the same digest, hashes quoted in 84% of the runs, every malicious chain rated
high or critical), at about 7 minutes per diagnosis on CPU instead of under 3.
See [docs/benchmark.md](docs/benchmark.md) for the cases, the method and the results.

```bash
go build -o bin/heimdall-bench ./cmd/heimdall-bench
./bin/heimdall-bench -style digest -runs 3 -out bench-results/dev-digest.jsonl
./bin/heimdall-bench -style digest -runs 3 -cases internal/ai/explain/bench/testdata/holdout \
  -out bench-results/holdout-digest.jsonl
./bin/heimdall-bench -summarize bench-results/dev-*.jsonl
```

## Security model

Heimdall observes hostile activity, so it treats everything it observes as hostile input.

- **Kernel safety first.** eBPF programs are bounded and verified; failures in the kernel
  are counted (`dropped_kernel`, `taint_errors_kernel`), never fatal.
- **Least privilege.** Only `heimdall` needs root, to load the probes. `heimdall-explain`
  should run as an unprivileged user: its tools can read only what that user can read.
- **Prompt-injection aware.** File paths and process names can be chosen by an attacker.
  They are sent to the model inside a `<data>` block declared as data, the free-text
  `message` field is never sent, and tool results are marked as data too.
- **Tools are an allowlist, not a plugin system.** The model can only call tools compiled
  into the binary and enabled with `-tools`. Tools are read-only, scoped to the chain,
  time-limited and truncated (4 KiB). Unknown or failing tools become error messages for
  the model, never actions. There is deliberately no way to define new tools (such as
  shell commands) from configuration.
- **Suggested commands are data too.** Paths and addresses in the `offline` report's
  "What to check" commands are single-quoted for the shell, so `$(...)`, backticks and
  `$VAR` in a file name stay literal. A value with control characters or invalid UTF-8
  gets no paste-ready command, only an escaped form to inspect by hand. Reports written
  by a model (`ollama`, `agent`) start with a warning line: the model read
  attacker-controlled data, its commands cannot be escaped, and you must read each one
  in full before running it, especially as root.
- **Terminal output is escaped.** File names and process names are chosen by the watched
  processes and can contain newlines, `ESC` sequences or bidi controls. In text mode, in
  `heimdall-explain` reports and in model answers, such strings are shown escaped (as a quoted
  Go literal or as `\xNN`), so they cannot forge an `ALERT` line or rewrite the screen. Report
  bodies are indented with `| ` so no line of them can pass for a header. JSON output is
  escaped by `encoding/json`.
- **No secrets on the command line.** API keys are read from the environment variable
  named by `-api-key-env`.
- **Local by default.** The default endpoints point to `127.0.0.1`; data leaves the
  machine only if you point `-base-url` elsewhere.

## Project layout

```
.
├── bpf/
│   ├── heimdall.bpf.c        # eBPF programs: exec, connect, fork, exit
│   ├── heimdall.h            # event structs shared with Go (explicit padding)
│   └── vmlinux.h             # generated from kernel BTF (git-ignored)
├── cmd/
│   ├── heimdall/             # the sensor: flags, signals, output
│   ├── heimdall-explain/     # the cold-path diagnosis worker
│   └── heimdall-bench/       # benchmark of the cold path on recorded chains
├── internal/
│   ├── probe/                # bpf2go bindings, attach/detach, taint map access
│   ├── pipeline/             # ring-buffer source, windowed analyzer, correlation
│   ├── ai/                   # hot-path statistics: EWMA, baseline, novelty sets
│   │   └── explain/          # cold path: chain collector, backends, agent, tools
│   │       └── bench/        # benchmark cases, recorded host, scorer
│   └── alert/                # alert schema shared by both binaries (JSON contract)
├── docs/                     # benchmark write-up, logo
└── Makefile
```

## Development

```bash
make build          # regenerate eBPF bindings and build both binaries
go vet ./...
go test ./...       # no root needed; eBPF loading is exercised by running the sensor
```

The test suite covers the statistics (including boundaries and zero-allocation checks on
the hot path), the analyzer and its correlation rules, the JSON contract, the chain
collector, the LLM clients against simulated servers (errors, timeouts, tool calls) and
the tools against a fake `/proc`.

To try the detection end to end, run the sensor with a short learning period and a short
window, then simulate a payload:

```bash
sudo ./bin/heimdall -quiet -window 2s -learn 8s
# in another shell, after the learning period:
cp /bin/bash /tmp/payload && /tmp/payload -c 'curl -s -m1 http://127.0.0.1:4444/; true'
```

## Versioning and releases

Heimdall follows [Semantic Versioning](https://semver.org). Releases are git tags
`vX.Y.Z`; every change is recorded in [CHANGELOG.md](CHANGELOG.md). While the major
version is 0, a minor release may change flags, alert formats and defaults.

Both binaries print their build identity:

```bash
./bin/heimdall -version
# heimdall v0.0.1 (99a24ea495dd) built 2026-12-08T18:00:00Z go1.25.0 linux/amd64
```

`make build` embeds `git describe --tags --always --dirty`; override it with
`make build VERSION=v0.0.1`. A plain `go build` falls back to the commit that Go
records in the binary.

To cut a release:

1. Move the `[Unreleased]` entries of `CHANGELOG.md` under a new `[X.Y.Z] - date`
   section and merge that change to `main`.
2. On GitHub, draft a new release: create the tag `vX.Y.Z` on `main`, and leave the
   notes empty to have them filled from the changelog. Publish it.
3. The [release workflow](.github/workflows/release.yml) starts on publication: it
   tests the code, builds the linux/amd64 and linux/arm64 archives and attaches
   them, with `SHA256SUMS`, to the release (a few minutes).

Pushing a tag alone does not start the workflow. Run it by hand (Actions → release →
Run workflow) for a dry run that builds the archives without touching any release.

Verify a downloaded archive with `sha256sum -c SHA256SUMS --ignore-missing`.

## Known limitations

- Only TCP connections are observed; UDP (and therefore DNS) is not yet covered.
- Chain marking starts when user space processes the `novel_exec`. A child forked in the
  first milliseconds, before the mark exists, is not linked (the payload's own
  connections are still correlated by pid).
- A chain is correlated once: after its first correlated connection, later ones only
  carry their own signals.
- Rule weights and thresholds are hand-tuned defaults, not learned.

## Roadmap

- More sensors: DNS/UDP, access to sensitive files (`openat`), scheduler and I/O latency.
- Learned models on the hot path (for example Isolation Forest) next to the fixed weights.
- Retrieval over past incidents to give the diagnosis historical context.
- Human-in-the-loop response actions, always behind explicit confirmation.

## License

Heimdall is licensed under the [Apache License 2.0](LICENSE), except the eBPF
programs in `bpf/`, which are licensed under GPL-2.0 (see their SPDX headers), as
required for programs that use GPL-only kernel helpers. The compiled eBPF bytecode
embedded in the binaries keeps its GPL-2.0 license.
