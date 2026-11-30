// SPDX-License-Identifier: LGPL-2.1-only

// This constraint keeps the Go tool from treating the file as cgo
// source. clang reads it as a comment.

//go:build ignore

#include <linux/bpf.h>
#include <bpf_helpers.h>

#define NAME_LEN 32

// The record of syscalls/sys_enter_openat, as in step02.
struct openat_args {
	unsigned short common_type;
	unsigned char common_flags;
	unsigned char common_preempt_count;
	int common_pid;
	int syscall_nr;
	long dfd;
	const char *filename;
	long flags;
	long mode;
};

// config has one slot, written from Go: key 0 holds the process ID
// (the thread group ID, or TGID) whose opens the program counts.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} config SEC(".maps");

// counts maps a file name, NUL-padded to 32 bytes, to its open count.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, char[NAME_LEN]);
	__type(value, __u64);
} counts SEC(".maps");

SEC("tracepoint/syscalls/sys_enter_openat")
int handle_openat(struct openat_args *ctx) {
	char name[NAME_LEN] = {};
	__u32 key = 0;
	__u64 one = 1;
	__u64 *count;
	__u32 *tgid;

	// The upper 32 bits are the TGID, the process ID getpid(2) returns;
	// the lower 32 bits are the ID of the calling thread.
	__u32 current = bpf_get_current_pid_tgid() >> 32;

	tgid = bpf_map_lookup_elem(&config, &key);
	if (!tgid || *tgid != current)
		return 0;

	if (bpf_probe_read_user_str(name, sizeof(name), ctx->filename) < 0)
		return 0;

	count = bpf_map_lookup_elem(&counts, name);
	if (!count) {
		if (bpf_map_update_elem(&counts, name, &one, BPF_NOEXIST) == 0)
			return 0;
		count = bpf_map_lookup_elem(&counts, name);
		if (!count)
			return 0;
	}
	__atomic_fetch_add(count, 1, __ATOMIC_RELAXED);
	return 0;
}

// bpf_probe_read_user_str is a GPL-only helper.
char LICENSE[] SEC("license") = "GPL";
