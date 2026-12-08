# Heimdall

Osservatore AI del kernel Linux basato su eBPF (C CO-RE) + Go (`cilium/ebpf`, `bpf2go`).

## Vertical slice attuale

```
tracepoint/sched/sched_process_exec
        │  (bpf/exec.bpf.c, CO-RE, vmlinux.h)
        ▼
BPF_MAP_TYPE_RINGBUF "events" (4 MiB)  ──full──▶ ringbuf_drops (PERCPU_ARRAY)
        │
        ▼
internal/pipeline.Source  (ReadInto con record riusato, decode zero-alloc)
        │  chan ExecEvent (bounded, drop non bloccante + contatore)
        ▼
cmd/heimdall  → stdout; SIGINT/SIGTERM → close reader → detach link → close objs
```

## Requisiti (Linux: WSL2 o VM)

- Kernel ≥ 5.8 (ringbuf, `bpf_ktime_get_boot_ns`) con BTF in `/sys/kernel/btf/vmlinux`
  (il kernel WSL2 Microsoft 6.x lo espone).
- `clang`, `llvm`, `libbpf-dev`, `bpftool`, `make`, Go ≥ 1.25.

### Setup WSL2 (Ubuntu 24.04)

Da PowerShell amministratore (richiede riavvio):

```powershell
wsl --install -d Ubuntu-24.04
```

Dentro Ubuntu:

```bash
sudo apt update
sudo apt install -y clang llvm libbpf-dev make linux-tools-common linux-tools-generic
# Go: la versione apt è troppo vecchia, usare il tarball ufficiale go.dev/dl
```

Su WSL il wrapper `bpftool` può rifiutare il kernel Microsoft: il Makefile usa
direttamente `/usr/lib/linux-tools/*/bpftool` se `bpftool` non è nel PATH.

## Uso

```bash
cd /mnt/c/Users/<utente>/Desktop/heimdall   # o un clone dentro il filesystem Linux (più veloce)
make check-env   # verifica kernel, BTF, clang, bpftool, libbpf, Go
make build       # vmlinux.h → bpf2go → bin/heimdall (statico, CGO_ENABLED=0)
make run         # sudo ./bin/heimdall
```

All'uscita stampa i contatori `received`, `dropped_userspace`, `dropped_kernel`, `malformed`, `alerts`.

## Rilevamento anomalie (hot path, Go puro)

`internal/pipeline.Analyzer` aggrega le exec su finestre tumbling e usa le primitive di `internal/ai`:

| Alert | Quando scatta | Score |
|---|---|---|
| `rate_spike` | conteggio exec di (programma, uid) nella finestra ≥ media EWMA + `z`·std | z-score |
| `novel_exec` | una exec accende almeno un segnale di novità; i segnali della stessa exec sono correlati in un solo alert | somma dei pesi (max 4) |

Segnali di `novel_exec`:

| Segnale | Significato | Peso |
|---|---|---|
| binario nuovo | eseguibile mai visto dopo il periodo di apprendimento | 1 |
| percorso volatile | il binario nuovo sta in `/tmp`, `/dev/shm`, `/var/tmp`, `/run/user`, fd o memfd | 2 |
| discendenza nuova | coppia padre→figlio mai vista (es. `nginx → sh`) | 1 |

Memoria limitata: al massimo 16384 chiavi di baseline e 65536 voci per insieme di novità (le eccedenze sono contate, non memorizzate).

```bash
sudo ./bin/heimdall -quiet -window 10s -learn 5m -z 4   # solo alert
sudo ./bin/heimdall -v                                    # anche statistiche per finestra
```

Flag: `-window`, `-learn`, `-z`, `-alpha`, `-warmup`, `-queue`, `-quiet`, `-v`.

Test: `go test ./...` (non serve root).
