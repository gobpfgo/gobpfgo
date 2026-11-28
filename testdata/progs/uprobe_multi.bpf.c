// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>

// The uprobe multi sections of the auto attach tests. The first three name
// the usdt_loop_target binary without a directory, so the attach finds it
// through PATH, and its two loop_site_? functions; the last two have no
// target or no pattern, which the automatic attach refuses. Every program
// counts its runs in counts; the tests attach one at a time. uprobe.session
// is in uprobe_session.bpf.c, because it needs a newer kernel.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} counts SEC(".maps");

static __always_inline int count_run(void) {
	__u32 key    = 0;
	__u64 *value = bpf_map_lookup_elem(&counts, &key);

	if (value)
		__sync_fetch_and_add(value, 1);

	return 0;
}

SEC("uprobe.multi/usdt_loop_target:loop_site_?")
int handle_multi(void *ctx) {
	return count_run();
}

SEC("uretprobe.multi/usdt_loop_target:loop_site_?")
int handle_multi_return(void *ctx) {
	return count_run();
}

SEC("uprobe.multi.s/usdt_loop_target:loop_site_?")
int handle_multi_sleepable(void *ctx) {
	return count_run();
}

SEC("uprobe.multi")
int handle_multi_bare(void *ctx) {
	return count_run();
}

SEC("uprobe.multi/usdt_loop_target")
int handle_multi_no_pattern(void *ctx) {
	return count_run();
}

char LICENSE[] SEC("license") = "GPL";
