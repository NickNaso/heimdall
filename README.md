# Heimdall

Osservatore AI del kernel Linux basato su eBPF (C CO-RE) + Go (`cilium/ebpf`, `bpf2go`).

## Vertical slice attuale

```
tracepoint/sched/sched_process_exec      tracepoint/sock/inet_sock_set_state
  exec_event (328 B)                        connect_event (64 B), solo TCP → SYN_SENT
        └───────────────┬───────────────────────┘   (bpf/heimdall.bpf.c, CO-RE)
                        ▼
BPF_MAP_TYPE_RINGBUF "events" (4 MiB)  ──full──▶ ringbuf_drops (PERCPU_ARRAY)
                        │  ogni record inizia con __u32 kind
                        ▼
internal/pipeline.Source  (ReadInto con record riusato, decode per kind, zero-alloc)
                        │  chan Event (bounded, drop non bloccante + contatore)
                        ▼
internal/pipeline.Analyzer → alert; cmd/heimdall → stdout
SIGINT/SIGTERM → close reader → detach link → close objs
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
| `novel_connect` | una connessione TCP in uscita accende almeno un segnale; se lo stesso processo ha una `novel_exec` recente, la eredita | pesi propri + score della exec |

Segnali:

| Segnale | Significato | Peso |
|---|---|---|
| binario nuovo | eseguibile mai visto dopo il periodo di apprendimento | 1 |
| percorso volatile | il binario nuovo sta in `/tmp`, `/dev/shm`, `/var/tmp`, `/run/user`, fd o memfd | 2 |
| discendenza nuova | coppia padre→figlio mai vista (es. `nginx → sh`) | 1 |
| porta di destinazione nuova | il programma si connette a una porta mai vista per lui | 1 |
| dopo exec anomala | il processo, o la radice della sua catena, ha avuto una `novel_exec` entro `-correlate` (2 min); usata una sola volta per catena | 2 |
| discendente di exec anomala | una exec avviene in un processo discendente di una `novel_exec` ancora aperta | 2 |

### Catene di processi

Quando una exec genera `novel_exec`, lo user space inserisce il pid nella mappa
`tainted` (`BPF_MAP_TYPE_LRU_HASH`, 8192 voci). Da lì la marcatura vive nel kernel:

- `tp_btf/sched_process_fork` copia la radice dal padre al figlio (solo nuovi processi, non thread);
- `tracepoint/sched/sched_process_exit` rimuove la voce all'uscita del processo;
- exec e connect riportano `root_pid`, così l'analizzatore collega l'evento alla radice.

```
bash → /tmp/payload            novel_exec    score 4 (radice, marcata)
payload → curl                 novel_exec    score 3 [discendenza nuova, discendente di exec anomala]
curl → 127.0.0.1:4444          novel_connect score 7 (1 porta nuova + 2 dopo exec anomala + 4 della radice)
```

Limiti noti:
- solo connessioni TCP (non UDP/DNS);
- la marcatura parte quando lo user space elabora la `novel_exec`: un figlio creato nei
  primi millisecondi, prima della marcatura, non viene collegato (la connessione del
  payload stesso resta comunque correlata per pid).

Memoria limitata: al massimo 16384 chiavi di baseline, 65536 voci per insieme di novità, 4096 exec aperte per la correlazione e 8192 processi marcati nel kernel (le eccedenze sono contate o espulse in LRU).

```bash
sudo ./bin/heimdall -quiet -window 10s -learn 5m -z 4   # solo alert
sudo ./bin/heimdall -v                                    # anche statistiche per finestra
```

Flag: `-window`, `-learn`, `-z`, `-alpha`, `-warmup`, `-correlate`, `-queue`, `-quiet`, `-v`.

Test: `go test ./...` (non serve root).
