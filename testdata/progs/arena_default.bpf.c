// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>

/* An ARENA map without max_entries: the open makes it the largest arena,
 * 4 GiB, in pages of the running kernel. default_counter is a global
 * __arena variable for arena_default_inc to increment.
 */
#define __arena __attribute__((address_space(1)))

struct {
	__uint(type, BPF_MAP_TYPE_ARENA);
	__uint(map_flags, BPF_F_MMAPABLE);
} arena SEC(".maps");

__u64 __arena default_counter = 1;

SEC("tp/syscalls/sys_enter_getppid")
int arena_default_inc(void *ctx) {
	default_counter++;
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
