// SPDX-License-Identifier: LGPL-2.1-only

// This constraint keeps the Go tool from treating the file as cgo
// source. clang reads it as a comment.

//go:build ignore

#include <linux/bpf.h>
#include <bpf_helpers.h>

#define NAME_LEN 32

// openat_args mirrors the record of the syscalls/sys_enter_openat
// tracepoint, as /sys/kernel/tracing/events/syscalls/sys_enter_openat/format
// describes it: the 8-byte common header, the system call number, then
// one 8-byte slot per system call argument.
struct openat_args {
	unsigned short common_type;         // offset 0
	unsigned char common_flags;         // offset 2
	unsigned char common_preempt_count; // offset 3
	int common_pid;                     // offset 4
	int syscall_nr;                     // offset 8, then 4 bytes of padding
	long dfd;                           // offset 16
	const char *filename;               // offset 24, a user-space pointer
	long flags;                         // offset 32
	long mode;                          // offset 40
};

// If the struct does not match the format file, the build stops here.
_Static_assert(__builtin_offsetof(struct openat_args, filename) == 24,
	       "filename must be at offset 24, as in the format file");

// counts maps a file name, NUL-padded to 32 bytes, to the number of
// openat(2) calls that named it.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, char[NAME_LEN]);
	__type(value, __u64);
} counts SEC(".maps");

SEC("tracepoint/syscalls/sys_enter_openat")
int handle_openat(struct openat_args *ctx) {
	// The key buffer starts zeroed, so every byte after the copied name
	// is 0 and two opens of the same name build the same 32-byte key.
	char name[NAME_LEN] = {};
	__u64 one = 1;
	__u64 *count;

	// filename points into the calling process's memory. Copy the
	// string, at most NAME_LEN bytes with its terminating NUL.
	if (bpf_probe_read_user_str(name, sizeof(name), ctx->filename) < 0)
		return 0;
	// The helper already NUL-terminates; this keeps the last byte 0 for
	// any reader, whatever the helper returned.
	name[NAME_LEN - 1] = '\0';

	count = bpf_map_lookup_elem(&counts, name);
	if (!count) {
		// First open of this name: insert a count of 1. BPF_NOEXIST
		// fails if another CPU inserted the name in between, and the
		// insert also fails when the map is full.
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
