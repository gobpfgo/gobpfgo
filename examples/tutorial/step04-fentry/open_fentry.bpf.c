// SPDX-License-Identifier: LGPL-2.1-only

// This constraint keeps the Go tool from treating the file as cgo
// source. clang reads it as a comment.

//go:build ignore

#include <linux/bpf.h>
#include <bpf_helpers.h>
#include <bpf_tracing.h>

// The program only passes the pointer on, so a declaration is enough.
struct open_how;

// counts has one slot: key 0 counts the do_sys_openat2 calls seen.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} counts SEC(".maps");

// The section names the kernel function. At load, the loader finds
// do_sys_openat2 in the kernel's BTF and the kernel checks the program
// against that prototype. BPF_PROG unpacks the arguments by position, so
// the program receives them typed, with no register macros.
SEC("fentry/do_sys_openat2")
int BPF_PROG(fentry_openat2, int dfd, const char *filename, struct open_how *how) {
	__u32 key = 0;
	__u64 *count;

	count = bpf_map_lookup_elem(&counts, &key);
	if (count)
		__atomic_fetch_add(count, 1, __ATOMIC_RELAXED);
	return 0;
}

// As in step01, the license the loader passes to the kernel.
char LICENSE[] SEC("license") = "GPL";
