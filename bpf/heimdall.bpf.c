// SPDX-License-Identifier: GPL-2.0
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "heimdall.h"

#define AF_INET  2
#define AF_INET6 10

char LICENSE[] SEC("license") = "GPL";

/* Ring buffer unico per tutti i tipi di evento. 4 MiB: potenza di 2, multiplo di PAGE_SIZE. */
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22);
} events SEC(".maps");

/* Eventi scartati in-kernel perché il ringbuf era pieno (somma per-CPU in Go). */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} ringbuf_drops SEC(".maps");

/*
 * Processi "marcati": tgid -> tgid della radice. Lo user space inserisce la
 * radice quando segnala una novel_exec; il kernel propaga la marcatura ai
 * figli su fork e la rimuove su exit. LRU: la memoria resta limitata anche
 * se qualche voce non viene ripulita (es. exit persa).
 */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, __u32);
	__type(value, __u32);
} tainted SEC(".maps");

/* Propagazioni della marcatura fallite su fork (somma per-CPU in Go). */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} taint_errors SEC(".maps");

/* Forzano l'emissione dei tipi in BTF per bpf2go (-type). */
const struct exec_event *unused_exec_event __attribute__((unused));
const struct connect_event *unused_connect_event __attribute__((unused));

static __always_inline void count_drop(void)
{
	__u32 key = 0;
	__u64 *cnt = bpf_map_lookup_elem(&ringbuf_drops, &key);
	/* Per-CPU + migrazione disabilitata durante il prog: incremento non atomico sicuro. */
	if (cnt)
		(*cnt)++;
}

static __always_inline __u32 root_of(__u32 tgid)
{
	__u32 *root = bpf_map_lookup_elem(&tainted, &tgid);
	return root ? *root : 0;
}

/*
 * tp_btf: riceve i task_struct tipizzati (BTF), quindi child->tgid/pid si
 * leggono direttamente, senza probe_read. Serve a distinguere un nuovo
 * processo (pid == tgid) da un nuovo thread, che non va propagato.
 */
SEC("tp_btf/sched_process_fork")
int BPF_PROG(handle_fork, struct task_struct *parent, struct task_struct *child)
{
	__u32 ptgid = parent->tgid;
	__u32 ctgid = child->tgid;
	__u32 *root;

	if (child->pid != ctgid)
		return 0;
	root = bpf_map_lookup_elem(&tainted, &ptgid);
	if (!root)
		return 0;
	if (bpf_map_update_elem(&tainted, &ctgid, root, BPF_ANY) < 0) {
		__u32 key = 0;
		__u64 *cnt = bpf_map_lookup_elem(&taint_errors, &key);
		if (cnt)
			(*cnt)++;
	}
	return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int handle_exit(void *ctx)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tgid = pid_tgid >> 32;

	/* Solo l'uscita del thread principale chiude il processo. */
	if ((__u32)pid_tgid != tgid)
		return 0;
	/* -ENOENT è il caso normale (processo mai marcato): nessun errore da contare. */
	bpf_map_delete_elem(&tainted, &tgid);
	return 0;
}

SEC("tracepoint/sched/sched_process_exec")
int handle_exec(struct trace_event_raw_sched_process_exec *ctx)
{
	struct exec_event *e;
	struct task_struct *task;
	__u64 pid_tgid, uid_gid;
	__u32 off;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count_drop();
		return 0;
	}

	pid_tgid = bpf_get_current_pid_tgid();
	uid_gid  = bpf_get_current_uid_gid();
	task     = (struct task_struct *)bpf_get_current_task();

	e->kind      = EVENT_EXEC;
	e->ts_ns     = bpf_ktime_get_boot_ns();
	e->cgroup_id = bpf_get_current_cgroup_id();
	e->pid       = pid_tgid >> 32;
	e->root_pid  = root_of(e->pid);
	e->ppid      = BPF_CORE_READ(task, real_parent, tgid);
	e->uid       = (__u32)uid_gid;
	e->gid       = uid_gid >> 32;
	bpf_get_current_comm(&e->comm, sizeof(e->comm));
	/* La memoria del ringbuf non è azzerata: su errore lascia la stringa vuota. */
	if (BPF_CORE_READ_STR_INTO(&e->pcomm, task, real_parent, comm) < 0)
		e->pcomm[0] = '\0';

	/* __data_loc: 16 bit bassi = offset dal ctx, 16 alti = lunghezza. */
	off = ctx->__data_loc_filename & 0xFFFF;
	if (bpf_probe_read_kernel_str(&e->filename, sizeof(e->filename), (void *)ctx + off) < 0)
		e->filename[0] = '\0';

	bpf_ringbuf_submit(e, 0);
	return 0;
}

/*
 * tcp_v4/v6_connect porta il socket in SYN_SENT nel contesto del processo che
 * chiama connect(): pid/uid/comm correnti sono quindi quelli giusti. Il filtro
 * è in-kernel, così le altre transizioni TCP (molto più frequenti) non
 * raggiungono mai il ringbuf.
 */
SEC("tracepoint/sock/inet_sock_set_state")
int handle_sock_state(struct trace_event_raw_inet_sock_set_state *ctx)
{
	struct connect_event *e;
	__u64 pid_tgid, uid_gid;

	if (ctx->protocol != IPPROTO_TCP || ctx->newstate != TCP_SYN_SENT)
		return 0;
	if (ctx->family != AF_INET && ctx->family != AF_INET6)
		return 0;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count_drop();
		return 0;
	}

	pid_tgid = bpf_get_current_pid_tgid();
	uid_gid  = bpf_get_current_uid_gid();

	e->kind      = EVENT_CONNECT;
	e->pid       = pid_tgid >> 32;
	e->uid       = (__u32)uid_gid;
	e->root_pid  = root_of(e->pid);
	e->_pad      = 0;
	e->family    = ctx->family;
	e->dport     = ctx->dport;
	e->ts_ns     = bpf_ktime_get_boot_ns();
	e->cgroup_id = bpf_get_current_cgroup_id();
	/*
	 * Niente memcpy dal ctx: clang fonde i due rami in un puntatore ctx+offset
	 * variabile, che il verifier rifiuta ("dereference of modified ctx ptr").
	 * bpf_probe_read_kernel accetta il puntatore come argomento.
	 */
	__builtin_memset(e->daddr, 0, sizeof(e->daddr));
	if (ctx->family == AF_INET) {
		if (bpf_probe_read_kernel(e->daddr, 4, ctx->daddr) < 0)
			__builtin_memset(e->daddr, 0, sizeof(e->daddr));
	} else {
		if (bpf_probe_read_kernel(e->daddr, 16, ctx->daddr_v6) < 0)
			__builtin_memset(e->daddr, 0, sizeof(e->daddr));
	}
	bpf_get_current_comm(&e->comm, sizeof(e->comm));

	bpf_ringbuf_submit(e, 0);
	return 0;
}
