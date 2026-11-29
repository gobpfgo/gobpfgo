// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>

/* Two maps for the placeholder and autocreate tests. The program counts its
 * runs in used and never references unused, so turning unused off leaves
 * the object loadable with unused on its placeholder descriptor, and turning
 * used off poisons the program's reference, which fails the load.
 */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} used SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, __u64);
} unused SEC(".maps");

SEC("tp/syscalls/sys_enter_getppid")
int count_getppid(void *ctx) {
	__u32 key    = 0;
	__u64 *value = bpf_map_lookup_elem(&used, &key);

	if (value)
		__sync_fetch_and_add(value, 1);

	return 0;
}

char LICENSE[] SEC("license") = "GPL";
