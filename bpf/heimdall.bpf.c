// SPDX-License-Identifier: GPL-2.0
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "heimdall.h"

#define AF_INET  2
#define AF_INET6 10

char LICENSE[] SEC("license") = "GPL";

/* Single ring buffer for every event type. 4 MiB: power of 2, multiple of PAGE_SIZE. */
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22);
} events SEC(".maps");

/* Events dropped in the kernel because the ring buffer was full (summed per CPU in Go). */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} ringbuf_drops SEC(".maps");

/*
 * Tainted processes: tgid -> chain root. User space inserts the
 * root when it reports a novel_exec; the kernel propagates the mark to
 * children on fork and removes it on exit. LRU keeps memory bounded even if
 * some entries are never cleaned up (e.g. a missed exit).
 */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, __u32);
	__type(value, struct taint_mark);
} tainted SEC(".maps");

/* Failed taint propagations on fork (summed per CPU in Go). */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} taint_errors SEC(".maps");

/* Force the types into BTF so bpf2go can generate them (-type). */
const struct exec_event *unused_exec_event __attribute__((unused));
const struct connect_event *unused_connect_event __attribute__((unused));

static __always_inline void count_drop(void)
{
	__u32 key = 0;
	__u64 *cnt = bpf_map_lookup_elem(&ringbuf_drops, &key);
	/* Per-CPU and migration disabled while the program runs: a non-atomic increment is safe. */
	if (cnt)
		(*cnt)++;
}

/*
 * The mark of the process tgid that started at start_ns. User space marks a
 * root some time after its exec: by then the pid may belong to another process,
 * which must not inherit the chain.
 */
static __always_inline struct taint_mark *mark_of(__u32 tgid, __u64 start_ns)
{
	struct taint_mark *mark = bpf_map_lookup_elem(&tainted, &tgid);

	return mark && mark->start_ns == start_ns ? mark : NULL;
}

static __always_inline void read_file_id(struct file_id *id, struct inode *inode)
{
	id->ino = 0;
	id->dev = 0;
	id->_pad = 0;
	if (!inode)
		return;
	id->ino = BPF_CORE_READ(inode, i_ino);
	id->dev = BPF_CORE_READ(inode, i_sb, s_dev);
}

/*
 * Records the path of dentry/vfsmnt into buf (see PATH_BUF_LEN), crossing
 * mount points like d_path(). bpf_d_path() is not allowed in tracepoints, and
 * the hooks where it is would require BPF LSM to be enabled on the host.
 * The walk is not atomic with respect to concurrent renames.
 *
 * The offset into buf lives in *len, in ring buffer memory, and is read back on
 * every iteration. The verifier does not track the contents of that memory, so
 * iterations converge to the same state; with the offset in a register it
 * follows every possible value and rejects the program as too large.
 */
static __always_inline void read_path(char *buf, volatile __u32 *len,
				      struct dentry *dentry, struct vfsmount *vfsmnt)
{
	struct mount *mnt = container_of(vfsmnt, struct mount, mnt);

	*len = 0;

	for (int i = 0; i < PATH_MAX_DEPTH; i++) {
		struct dentry *parent = BPF_CORE_READ(dentry, d_parent);
		struct dentry *mnt_root = BPF_CORE_READ(mnt, mnt.mnt_root);
		__u32 detached = 0;
		__u32 off;
		long n;

		if (dentry == mnt_root) {
			struct mount *up = BPF_CORE_READ(mnt, mnt_parent);

			if (up == mnt)
				return;
			/* Continue from the directory this mount is mounted on. */
			dentry = BPF_CORE_READ(mnt, mnt_mountpoint);
			mnt = up;
			continue;
		}
		if (dentry == parent)
			detached = PATH_DETACHED;
		off = *len;
		if (off >= PATH_BUF_LEN)
			break;
		n = bpf_probe_read_kernel_str(buf + (off & (PATH_BUF_LEN - 1)), NAME_BUF_LEN,
					      BPF_CORE_READ(dentry, d_name.name));
		if (n < 0)
			break;
		*len = (off + n) | detached;
		if (detached)
			return;
		dentry = parent;
	}
	/* Keep the length: the bytes after it are stale ring buffer memory. */
	*len |= PATH_TRUNCATED;
}

/*
 * tp_btf receives BTF-typed task_structs, so child->tgid/pid can be read
 * directly without probe_read. It tells a new process (pid == tgid) apart
 * from a new thread, which must not be propagated.
 */
SEC("tp_btf/sched_process_fork")
int BPF_PROG(handle_fork, struct task_struct *parent, struct task_struct *child)
{
	__u32 ptgid = parent->tgid;
	__u32 ctgid = child->tgid;
	struct taint_mark *mark, copy = {};

	if (child->pid != ctgid)
		return 0;
	mark = mark_of(ptgid, parent->group_leader->start_boottime);
	if (!mark)
		return 0;
	copy.root_pid = mark->root_pid;
	copy.root_start_ns = mark->root_start_ns;
	copy.start_ns = child->start_boottime;
	if (bpf_map_update_elem(&tainted, &ctgid, &copy, BPF_ANY) < 0) {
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
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();

	/*
	 * The process ends with its last thread, not with its main thread: the
	 * main thread may exit first, and an exec from another thread kills it
	 * while the process lives on. do_exit() decrements live before this
	 * tracepoint.
	 */
	if (BPF_CORE_READ(task, signal, live.counter) != 0)
		return 0;
	/* -ENOENT is the normal case (process never tainted): nothing to count. */
	bpf_map_delete_elem(&tainted, &tgid);
	return 0;
}

SEC("tracepoint/sched/sched_process_exec")
int handle_exec(struct trace_event_raw_sched_process_exec *ctx)
{
	struct exec_event *e;
	struct task_struct *task;
	struct taint_mark *mark;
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
	e->ppid      = BPF_CORE_READ(task, real_parent, tgid);
	e->uid       = (__u32)uid_gid;
	e->gid       = uid_gid >> 32;
	e->start_ns  = BPF_CORE_READ(task, group_leader, start_boottime);
	e->pstart_ns = BPF_CORE_READ(task, real_parent, group_leader, start_boottime);
	mark = mark_of(e->pid, e->start_ns);
	e->root_pid      = mark ? mark->root_pid : 0;
	e->root_start_ns = mark ? mark->root_start_ns : 0;
	read_file_id(&e->exe_id, BPF_CORE_READ(task, mm, exe_file, f_inode));
	read_file_id(&e->pexe_id, BPF_CORE_READ(task, real_parent, mm, exe_file, f_inode));
	bpf_get_current_comm(&e->comm, sizeof(e->comm));
	/* Ring buffer memory is not zeroed: on error leave an empty string. */
	if (BPF_CORE_READ_STR_INTO(&e->pcomm, task, real_parent, comm) < 0)
		e->pcomm[0] = '\0';

	/* __data_loc: low 16 bits = offset from ctx, high 16 bits = length. */
	off = ctx->__data_loc_filename & 0xFFFF;
	if (bpf_probe_read_kernel_str(&e->filename, sizeof(e->filename), (void *)ctx + off) < 0)
		e->filename[0] = '\0';

	/*
	 * Only the bytes counted by exe_len and cwd_len are meaningful: the rest
	 * of the buffers is stale ring buffer memory that user space ignores.
	 */
	read_path(e->exe, &e->exe_len, BPF_CORE_READ(task, mm, exe_file, f_path.dentry),
		  BPF_CORE_READ(task, mm, exe_file, f_path.mnt));
	e->cwd_len = 0;
	__builtin_memset(&e->cwd_id, 0, sizeof(e->cwd_id));
	if (e->filename[0] != '/') {
		read_file_id(&e->cwd_id, BPF_CORE_READ(task, fs, pwd.dentry, d_inode));
		read_path(e->cwd, &e->cwd_len, BPF_CORE_READ(task, fs, pwd.dentry),
			  BPF_CORE_READ(task, fs, pwd.mnt));
	}

	bpf_ringbuf_submit(e, 0);
	return 0;
}

/*
 * tcp_v4/v6_connect moves the socket to SYN_SENT in the context of the
 * process calling connect(), so the current pid/uid/comm are the right ones.
 * Filtering happens in the kernel, so the other (far more frequent) TCP
 * transitions never reach the ring buffer.
 */
SEC("tracepoint/sock/inet_sock_set_state")
int handle_sock_state(struct trace_event_raw_inet_sock_set_state *ctx)
{
	struct connect_event *e;
	struct task_struct *task;
	struct taint_mark *mark;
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
	task     = (struct task_struct *)bpf_get_current_task();

	e->start_ns  = BPF_CORE_READ(task, group_leader, start_boottime);
	read_file_id(&e->exe_id, BPF_CORE_READ(task, mm, exe_file, f_inode));
	e->kind      = EVENT_CONNECT;
	e->pid       = pid_tgid >> 32;
	e->uid       = (__u32)uid_gid;
	mark = mark_of(e->pid, e->start_ns);
	e->root_pid      = mark ? mark->root_pid : 0;
	e->root_start_ns = mark ? mark->root_start_ns : 0;
	e->_pad      = 0;
	e->family    = ctx->family;
	e->dport     = ctx->dport;
	e->ts_ns     = bpf_ktime_get_boot_ns();
	e->cgroup_id = bpf_get_current_cgroup_id();
	/*
	 * No memcpy from ctx: clang merges the two branches into a variable
	 * ctx+offset pointer, which the verifier rejects ("dereference of
	 * modified ctx ptr"). bpf_probe_read_kernel takes the pointer as an
	 * argument instead.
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
