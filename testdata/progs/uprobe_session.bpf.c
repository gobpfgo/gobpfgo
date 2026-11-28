// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>

// The uprobe.session section of the auto attach tests, on the same target as
// uprobe_multi.bpf.c. Returning 0 from the entry run asks for the return run
// too, so one call of each loop_site_? function counts two.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} counts SEC(".maps");

SEC("uprobe.session/usdt_loop_target:loop_site_?")
int handle_session(void *ctx) {
	__u32 key    = 0;
	__u64 *value = bpf_map_lookup_elem(&counts, &key);

	if (value)
		__sync_fetch_and_add(value, 1);

	return 0;
}

char LICENSE[] SEC("license") = "GPL";
