/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __HEIMDALL_H
#define __HEIMDALL_H

#define TASK_COMM_LEN 16
#define FILENAME_LEN  256

/*
 * Tutti gli eventi nel ringbuf iniziano con __u32 kind: lo user space legge
 * i primi 4 byte e poi interpreta il record con la struct giusta.
 */
enum event_kind {
	EVENT_EXEC    = 1,
	EVENT_CONNECT = 2,
};

/*
 * Layout condivisi kernel <-> Go (bpf2go genera le struct Go da BTF).
 * Nessun padding implicito: campi ordinati per allineamento, padding
 * esplicito dove serve, sizeof multiplo di 8. Se aggiungi campi mantieni
 * l'invariante.
 */

/* sizeof == 328 */
struct exec_event {
	__u32 kind;       /* EVENT_EXEC */
	__u32 pid;        /* tgid */
	__u32 ppid;       /* real_parent->tgid */
	__u32 uid;
	__u32 gid;
	__u32 root_pid;   /* radice della catena marcata (mappa tainted), 0 se nessuna */
	__u64 ts_ns;      /* bpf_ktime_get_boot_ns() */
	__u64 cgroup_id;
	char  comm[TASK_COMM_LEN];   /* programma appena eseguito */
	char  pcomm[TASK_COMM_LEN];  /* real_parent->comm */
	char  filename[FILENAME_LEN];
};

/* Connessione TCP in uscita (transizione verso SYN_SENT). sizeof == 72 */
struct connect_event {
	__u32 kind;       /* EVENT_CONNECT */
	__u32 pid;        /* tgid del processo che chiama connect() */
	__u32 uid;
	__u32 root_pid;   /* radice della catena marcata, 0 se nessuna */
	__u16 family;     /* AF_INET (2) o AF_INET6 (10) */
	__u16 dport;      /* ordine dell'host */
	__u32 _pad;
	__u64 ts_ns;
	__u64 cgroup_id;
	__u8  daddr[16];  /* IPv4 nei primi 4 byte, IPv6 per intero */
	char  comm[TASK_COMM_LEN];
};

#endif /* __HEIMDALL_H */
