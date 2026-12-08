/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __HEIMDALL_H
#define __HEIMDALL_H

#define TASK_COMM_LEN 16
#define FILENAME_LEN  256

/*
 * Every event in the ring buffer starts with a __u32 kind: user space reads
 * the first 4 bytes and then decodes the record with the matching struct.
 */
enum event_kind {
	EVENT_EXEC    = 1,
	EVENT_CONNECT = 2,
};

/*
 * Layouts shared between kernel and Go (bpf2go generates the Go structs from BTF).
 * No implicit padding: fields are ordered by alignment, explicit padding where
 * needed, sizeof is a multiple of 8. Keep this invariant when adding fields.
 */

/* sizeof == 328 */
struct exec_event {
	__u32 kind;       /* EVENT_EXEC */
	__u32 pid;        /* tgid */
	__u32 ppid;       /* real_parent->tgid */
	__u32 uid;
	__u32 gid;
	__u32 root_pid;   /* root of the tainted chain (tainted map), 0 if none */
	__u64 ts_ns;      /* bpf_ktime_get_boot_ns() */
	__u64 cgroup_id;
	char  comm[TASK_COMM_LEN];   /* program just executed */
	char  pcomm[TASK_COMM_LEN];  /* real_parent->comm */
	char  filename[FILENAME_LEN];
};

/* Outgoing TCP connection (transition to SYN_SENT). sizeof == 72 */
struct connect_event {
	__u32 kind;       /* EVENT_CONNECT */
	__u32 pid;        /* tgid of the process calling connect() */
	__u32 uid;
	__u32 root_pid;   /* root of the tainted chain, 0 if none */
	__u16 family;     /* AF_INET (2) or AF_INET6 (10) */
	__u16 dport;      /* host byte order */
	__u32 _pad;
	__u64 ts_ns;
	__u64 cgroup_id;
	__u8  daddr[16];  /* IPv4 in the first 4 bytes, IPv6 in full */
	char  comm[TASK_COMM_LEN];
};

#endif /* __HEIMDALL_H */
