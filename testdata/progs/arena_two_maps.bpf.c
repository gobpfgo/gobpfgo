// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>

/* Two ARENA maps in .maps: an object may declare only one, so the open
 * fails with EINVAL and names both.
 */
#define __arena __attribute__((address_space(1)))

struct {
	__uint(type, BPF_MAP_TYPE_ARENA);
	__uint(map_flags, BPF_F_MMAPABLE);
	__uint(max_entries, 1);
} arena_one SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARENA);
	__uint(map_flags, BPF_F_MMAPABLE);
	__uint(max_entries, 1);
} arena_two SEC(".maps");

__u64 __arena arena_counter = 1;

SEC("tp/syscalls/sys_enter_getppid")
int arena_inc(void *ctx) {
	arena_counter++;
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
