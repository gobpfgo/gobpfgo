// SPDX-License-Identifier: LGPL-2.1-only

// This constraint keeps the Go tool from treating the file as cgo
// source. clang reads it as a comment.

//go:build ignore

#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <bpf_helpers.h>
#include <bpf_tracing.h>

#define NAME_LEN 32

// counts maps a file name, NUL-padded to 32 bytes, to the number of
// do_sys_openat2 calls that named it.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, char[NAME_LEN]);
	__type(value, __u64);
} counts SEC(".maps");

// failures has one slot: key 0 counts the calls that returned an error.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} failures SEC(".maps");

// The kernel runs this at the entry of do_sys_openat2(int dfd,
// const char __user *filename, struct open_how *how). ctx holds the CPU
// registers; the second argument is in the register PT_REGS_PARM2 names
// for the target architecture.
SEC("kprobe/do_sys_openat2")
int kprobe_openat2(struct pt_regs *ctx) {
	const char *filename = (const char *)PT_REGS_PARM2(ctx);
	char name[NAME_LEN] = {};
	__u64 one = 1;
	__u64 *count;

	if (bpf_probe_read_user_str(name, sizeof(name), filename) < 0)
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

// The kernel runs this when do_sys_openat2 returns. The return value, a
// file descriptor or a negative errno, is in the register PT_REGS_RC names.
SEC("kretprobe/do_sys_openat2")
int kretprobe_openat2(struct pt_regs *ctx) {
	// do_sys_openat2 returns a long on 5.10 and an int on 6.18. Casting
	// the register to int keeps the low 32 bits, which hold the result
	// in both cases.
	int ret = (int)PT_REGS_RC(ctx);
	__u32 key = 0;
	__u64 *count;

	if (ret >= 0)
		return 0;

	count = bpf_map_lookup_elem(&failures, &key);
	if (count)
		__atomic_fetch_add(count, 1, __ATOMIC_RELAXED);
	return 0;
}

// bpf_probe_read_user_str is a GPL-only helper.
char LICENSE[] SEC("license") = "GPL";
