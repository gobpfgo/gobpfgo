// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>

// One program for each load strategy a section prefix gives. The object
// loads as compiled: xdp_auto loads, the '?' programs are skipped and the
// '!' program waits for a manual load. xdp_rejected reads packet data
// without a bounds check, which the verifier refuses, so the object load
// fails once it is turned on. xdp_untyped is in a section no definition
// matches and loads only once it is given a type.

// target_tgid, when not zero, limits tp_manual to that process. counts and
// manual_runs count its runs, so a test sees that the code the object load
// relocated for it still reaches the object's map and .bss.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} target_tgid SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} counts SEC(".maps");

__u64 manual_runs;

SEC("xdp")
int xdp_auto(struct xdp_md *ctx) {
	return XDP_PASS;
}

SEC("?xdp")
int xdp_disabled(struct xdp_md *ctx) {
	return XDP_PASS;
}

SEC("?xdp")
int xdp_rejected(struct xdp_md *ctx) {
	return *(int *)(long)ctx->data;
}

SEC("!tp/syscalls/sys_enter_getppid")
int tp_manual(void *ctx) {
	__u32 key   = 0;
	__u32 tgid  = bpf_get_current_pid_tgid() >> 32;
	__u32 *want = bpf_map_lookup_elem(&target_tgid, &key);
	__u64 *value;

	if (want && *want && *want != tgid)
		return 0;

	value = bpf_map_lookup_elem(&counts, &key);
	if (value)
		__sync_fetch_and_add(value, 1);
	__sync_fetch_and_add(&manual_runs, 1);
	return 0;
}

SEC("?gobpfgo_untyped")
int xdp_untyped(struct xdp_md *ctx) {
	return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
