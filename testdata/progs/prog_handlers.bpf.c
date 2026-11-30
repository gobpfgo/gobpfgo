// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>

// Programs for custom section handlers. Every section starts with '?', so
// the object loads nothing until a case turns a program on.
//
// handler_exact is in "gobpfgo_handler", which an exact handler and a
// "gobpfgo_handler+" handler match; handler_slash is in
// "gobpfgo_handler/sys_enter_getpid", which "gobpfgo_handler/" and
// "gobpfgo_handler+" match; handler_other is in "gobpfgo_handlerx", which
// none of them matches, only the fallback handler. handler_builtin is in a
// tp section of libbpf's table, which a "tp/" handler takes over.
// handler_xdp is an XDP program whose expected attach type the handler
// callbacks change, which a devmap shows by taking it or not.
//
// target_tgid, when not zero, limits the counting programs to that
// process, and counts has a slot for each of them.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} target_tgid SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, __u64);
} counts SEC(".maps");

// count adds one to counts[slot] when the current process is the target.
static __always_inline int count(__u32 slot) {
	__u32 key   = 0;
	__u32 tgid  = bpf_get_current_pid_tgid() >> 32;
	__u32 *want = bpf_map_lookup_elem(&target_tgid, &key);
	__u64 *value;

	if (want && *want && *want != tgid)
		return 0;

	value = bpf_map_lookup_elem(&counts, &slot);
	if (value)
		__sync_fetch_and_add(value, 1);

	return 0;
}

SEC("?gobpfgo_handler")
int handler_exact(void *ctx) {
	return count(0);
}

SEC("?gobpfgo_handler/sys_enter_getpid")
int handler_slash(void *ctx) {
	return count(1);
}

SEC("?gobpfgo_handlerx")
int handler_other(void *ctx) {
	return count(2);
}

SEC("?tp/syscalls/sys_enter_getpid")
int handler_builtin(void *ctx) {
	return count(3);
}

SEC("?gobpfgo_xdp")
int handler_xdp(struct xdp_md *ctx) {
	return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
