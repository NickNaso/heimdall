// SPDX-License-Identifier: GPL-2.0
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include "heimdall.h"

char LICENSE[] SEC("license") = "GPL";

/* 4 MiB: deve essere potenza di 2 e multiplo di PAGE_SIZE. */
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

/* Forza l'emissione del tipo in BTF così bpf2go può generare la struct Go (-type exec_event). */
const struct exec_event *unused_exec_event __attribute__((unused));

SEC("tracepoint/sched/sched_process_exec")
int handle_exec(struct trace_event_raw_sched_process_exec *ctx)
{
	struct exec_event *e;
	struct task_struct *task;
	__u64 pid_tgid, uid_gid;
	__u32 off;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		__u32 key = 0;
		__u64 *cnt = bpf_map_lookup_elem(&ringbuf_drops, &key);
		/* Per-CPU + migrazione disabilitata durante il prog: incremento non atomico sicuro. */
		if (cnt)
			(*cnt)++;
		return 0;
	}

	pid_tgid = bpf_get_current_pid_tgid();
	uid_gid  = bpf_get_current_uid_gid();
	task     = (struct task_struct *)bpf_get_current_task();

	e->ts_ns     = bpf_ktime_get_boot_ns();
	e->cgroup_id = bpf_get_current_cgroup_id();
	e->pid       = pid_tgid >> 32;
	e->ppid      = BPF_CORE_READ(task, real_parent, tgid);
	e->uid       = (__u32)uid_gid;
	e->gid       = uid_gid >> 32;
	bpf_get_current_comm(&e->comm, sizeof(e->comm));
	/* La memoria del ringbuf non è azzerata: su errore lascia la stringa vuota. */
	if (BPF_CORE_READ_STR_INTO(&e->pcomm, task, real_parent, comm) < 0)
		e->pcomm[0] = '\0';

	/* __data_loc: 16 bit bassi = offset dal ctx, 16 alti = lunghezza. */
	off = ctx->__data_loc_filename & 0xFFFF;
	/* La memoria riservata nel ringbuf non è azzerata: su errore evita dati stale. */
	if (bpf_probe_read_kernel_str(&e->filename, sizeof(e->filename), (void *)ctx + off) < 0)
		e->filename[0] = '\0';

	bpf_ringbuf_submit(e, 0);
	return 0;
}
