// SPDX-License-Identifier: LGPL-2.1-only

// This constraint keeps the Go tool from treating the file as cgo
// source. clang reads it as a comment.

//go:build ignore

#include <linux/bpf.h>
#include <bpf_helpers.h>

// counts is an array map with one slot: key 0 holds the number of
// openat(2) calls seen since the program was attached.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} counts SEC(".maps");

// The section name tells the loader the program type and the hook: a
// tracepoint program for the syscalls/sys_enter_openat tracepoint.
SEC("tracepoint/syscalls/sys_enter_openat")
int handle_open(void *ctx) {
	__u32 key = 0;
	__u64 *value;

	// The helper returns a pointer into the map value, or NULL.
	value = bpf_map_lookup_elem(&counts, &key);
	if (value)
		// Other CPUs may run the program at the same time, so the
		// increment is atomic. With the result unused, clang emits the
		// plain atomic add that every kernel from 5.10 accepts.
		__atomic_fetch_add(value, 1, __ATOMIC_RELAXED);

	return 0;
}

// The kernel lets only programs with a GPL-compatible license call
// GPL-only helpers, such as bpf_probe_read_kernel.
char LICENSE[] SEC("license") = "GPL";
