// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>

// target_tgid, when not zero, limits the count to that process; counts
// counts the program runs. Both programs share the counter, and the tests
// attach one at a time.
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

static __always_inline int count_call(void) {
	__u32 key   = 0;
	__u32 tgid  = bpf_get_current_pid_tgid() >> 32;
	__u32 *want = bpf_map_lookup_elem(&target_tgid, &key);
	__u64 *value;

	if (want && *want && *want != tgid)
		return 0;

	value = bpf_map_lookup_elem(&counts, &key);
	if (value)
		__sync_fetch_and_add(value, 1);

	return 0;
}

SEC("ksyscall/getpid")
int handle_ksyscall(void *ctx) {
	return count_call();
}

SEC("kretsyscall/getpid")
int handle_kretsyscall(void *ctx) {
	return count_call();
}

// The bare section names no system call, so it has no automatic attach.
SEC("ksyscall")
int handle_ksyscall_bare(void *ctx) {
	return count_call();
}

char LICENSE[] SEC("license") = "GPL";
