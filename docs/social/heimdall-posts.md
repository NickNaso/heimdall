# Heimdall social posts (English)

## LinkedIn
Image: heimdall-cover-linkedin-1200x627.png (optionally add heimdall-architecture-1600x900.png and heimdall-alert-chain-1600x900.png as a carousel)

I'm building Heimdall, an AI-assisted observer for the Linux kernel.

Instead of collecting mountains of logs and searching through them afterwards, Heimdall watches events as they happen and reconstructs the story behind them.

How it works:
🔹 eBPF sensors (C, CO-RE) on stable kernel tracepoints capture process executions and outgoing TCP connections. No kernel modules, no kprobes: every program is checked by the verifier before it loads.
🔹 A Go hot path (cilium/ebpf) decodes events with zero allocations and learns adaptive baselines (EWMA) to flag what is new or abnormal in real time. Every alert lists the signals that fired, so there is no black box.
🔹 Chain correlation: alerts don't stay isolated. A suspicious process is marked in the kernel and the mark follows its children, so a payload in /tmp that launches curl towards a never-seen port becomes one chain with a severity and a score.
🔹 A cold path with a local LLM agent (Ollama) investigates the chain with read-only tools (process info, file hashes) and writes a diagnostic report. By default the data never leaves the machine, and a slow model can never slow down the sensor.

The most interesting lesson so far: a 7B model (qwen2.5:7b) can call tools, but struggles to make real use of what they return. Next step: comparing larger local models and remote ones on the same chain.

If you work on eBPF, runtime security or AI for observability, I'd love to compare notes. 👇

#eBPF #Linux #Golang #Observability #Cybersecurity #AI #LLM

## X (single post, fits 280)
Image: heimdall-cover-x-1600x900.png

Building Heimdall 🛡: eBPF sensors in the Linux kernel, EWMA anomaly baselines in Go, and a local LLM agent that investigates suspicious process chains with read-only tools.

/tmp/payload → curl → new port = 1 correlated alert + AI report, all on-device.

#eBPF #Golang #AI

## X (optional thread, replies to the post above)

2/ How it works: eBPF tracepoints (C, CO-RE) → ring buffer → Go hot path with zero-alloc decode and EWMA baselines.

A separate, unprivileged worker explains the alerts. They talk through a pipe, so a slow model can never slow down the sensor.
Image: heimdall-architecture-1600x900.png

3/ Alerts are linked by process chain. The mark is set in the kernel and follows the children, so a payload that hands its work to curl is still one story, with a score and a severity.
Image: heimdall-alert-chain-1600x900.png

4/ Lesson so far: qwen2.5:7b calls the tools, but barely uses what they return.

Next: comparing larger local models and remote ones on the same chain.
