// SPDX-License-Identifier: LGPL-2.1-only

// This constraint keeps the Go tool from treating the file as cgo
// source. clang reads it as a comment.

//go:build ignore

#include <linux/bpf.h>
#include <bpf_helpers.h>

// open_count holds one counter. LIBBPF_PIN_BY_NAME makes the loader pin
// the map at <pin root>/open_count, or reuse the map already pinned there.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} open_count SEC(".maps");

// target_tgid is set by Go before the load, so the program counts only
// the opens of the process that attached it.
const volatile __u32 target_tgid = 0;

SEC("tracepoint/syscalls/sys_enter_openat")
int count_openat(void *ctx) {
	__u32 key = 0;
	__u64 *count;

	if ((bpf_get_current_pid_tgid() >> 32) != target_tgid)
		return 0;
	count = bpf_map_lookup_elem(&open_count, &key);
	if (count)
		__atomic_fetch_add(count, 1, __ATOMIC_RELAXED);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
