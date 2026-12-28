# Changelog

All notable changes to Heimdall are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
While the major version is 0, any minor release may change flags, alert formats
and defaults.

## [Unreleased]

### Added

- `make vet`, a CI workflow, `SECURITY.md`, SPDX headers on the Go files and
  `heimdall-explain -request-timeout`.
- Alerts carry `start_ns`, `ppid_start_ns` and `root_start_ns`, which identify a
  process even after its pid is reused.

### Changed

- The `ollama` backend is now a deprecated alias for `agent` without tools.
- `heimdall-explain -timeout` defaults to 5m.
- Novelty of lineages and destination ports also depends on the executable, so a
  process cannot pass for another by changing its name.

### Fixed

- A chain's later execs are still marked as descendants after its first
  correlated connection.
- The chain mark survives the exit of the main thread and an exec from another
  thread.
- Reused pids no longer inherit a chain, in the sensor or in `heimdall-explain`,
  and descendants of an exited root stay with it. `process_info` discloses only
  processes whose start time matches the alerts, parents and children included.
- Stale ring buffer bytes no longer make one binary or lineage look new again.
- An executable nested too deep to resolve gets `suspicious_path`, and equal names
  in different directories too deep to resolve are different binaries.
- A root that execs again keeps its higher score; a root that cannot be
  remembered is not marked.
- A full rate baseline forgets idle keys and raises `sensor_degraded`; lost
  events are logged while the sensor runs.
- `heimdall-explain` reports `sensor_degraded`, no longer drops bursts of chains
  or anything of an `-in` file, never drops `sensor_degraded` behind waiting
  chains, shows the new alert in the follow-up of a full chain, keeps context for late alerts, keeps the most severe
  alerts of a full chain, accepts unknown signal names, names only enabled tools
  in the agent prompt and does not resolve `..` lexically in `file_info`.
- Relative and non-canonical exec paths (`./payload`, `//tmp/x`,
  `/var/../tmp/x`) and symlinks to a binary in a volatile directory now get
  `suspicious_path`. Alerts report an absolute path where it can be resolved,
  and one file reached by different spellings is one `new_binary` (except
  through symlinks or `..`).
  ([#3](https://github.com/NickNaso/heimdall/issues/3))
- `heimdall` and `heimdall-explain` are no longer killed by SIGPIPE when stdout
  closes. They shut down and log their final counters.
  ([#2](https://github.com/NickNaso/heimdall/issues/2))

## [0.0.1] - 2026-12-08

First tagged release.

### Added

- `heimdall` sensor: eBPF CO-RE programs on stable tracepoints
  (`sched_process_exec`, `sched_process_fork`, `sched_process_exit`,
  `inet_sock_set_state`), streamed to user space through a ring buffer, with
  in-kernel filtering of outgoing TCP connections and in-kernel process-chain
  tracking.
- Go pipeline with a reused ring-buffer record, bounded queues and explicit drop
  counters at every stage.
- Explainable detection: `rate_spike` (EWMA baseline and z-score), `novel_exec`,
  `novel_connect` and `sensor_degraded` alerts, each listing the signals that
  fired and their score.
- Process-chain correlation: the taint of a suspicious process follows its
  children, so later execs and connections inherit its score.
- `-json` output: one alert per line, for `heimdall-explain`.
- `heimdall-explain` diagnosis worker: groups alerts by process chain and writes
  a report with the `offline` (rules), `ollama` (local LLM) or `agent` (LLM with
  read-only investigation tools) backend.
- `-version` flag on both binaries; release builds inject the version, commit and
  build date with `-ldflags`.
- Release archives for linux/amd64 and linux/arm64 with SHA256 checksums.
- Apache License 2.0 for the project; the eBPF programs in `bpf/` stay GPL-2.0.

### Security

- Fixed shell command injection in the offline report's "What to check"
  commands ([GHSA-7h63-gr8v-xx8m](https://github.com/NickNaso/heimdall/security/advisories/GHSA-7h63-gr8v-xx8m)).
- Fixed `file_info` blocking the explain worker forever on a FIFO swapped in
  between `Lstat` and `Open` ([GHSA-96qc-ggh2-c8gf](https://github.com/NickNaso/heimdall/security/advisories/GHSA-96qc-ggh2-c8gf)).
- Fixed full novelty sets silently turning off `new_binary`, `new_lineage` and
  `new_dest_port` detection; sets now evict and raise `sensor_degraded`
  ([GHSA-pq9w-hwf3-c2fc](https://github.com/NickNaso/heimdall/security/advisories/GHSA-pq9w-hwf3-c2fc)).
- Fixed terminal escape and line injection through observed file names and
  process names ([GHSA-8qc6-2crc-c75c](https://github.com/NickNaso/heimdall/security/advisories/GHSA-8qc6-2crc-c75c)).

[Unreleased]: https://github.com/NickNaso/heimdall/compare/v0.0.1...HEAD
[0.0.1]: https://github.com/NickNaso/heimdall/releases/tag/v0.0.1
