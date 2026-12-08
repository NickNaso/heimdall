/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __HEIMDALL_H
#define __HEIMDALL_H

#define TASK_COMM_LEN 16
#define FILENAME_LEN  256

/*
 * Layout condiviso kernel <-> Go (bpf2go genera la struct Go da BTF).
 * Campi ordinati per dimensione decrescente: nessun padding implicito,
 * sizeof == 320, multiplo di 8. Se aggiungi campi, mantieni l'invariante
 * o aggiungi padding esplicito (__u32 _pad).
 */
struct exec_event {
	__u64 ts_ns;      /* bpf_ktime_get_boot_ns() */
	__u64 cgroup_id;
	__u32 pid;        /* tgid */
	__u32 ppid;       /* real_parent->tgid */
	__u32 uid;
	__u32 gid;
	char  comm[TASK_COMM_LEN];   /* programma appena eseguito */
	char  pcomm[TASK_COMM_LEN];  /* real_parent->comm */
	char  filename[FILENAME_LEN];
};

#endif /* __HEIMDALL_H */
