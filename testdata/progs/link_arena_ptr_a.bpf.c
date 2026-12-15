// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>

/* The ARENA map of the linked object, and global __arena variables that
 * the static linker places first in the output .addr_space.1, so the
 * variables of link_arena_ptr_b.bpf.c land after them.
 */
#define __arena __attribute__((address_space(1)))

struct {
	__uint(type, BPF_MAP_TYPE_ARENA);
	__uint(map_flags, BPF_F_MMAPABLE);
	__uint(max_entries, 1);
} arena SEC(".maps");

__u64 __arena arena_first[3] = {1, 2, 3};

SEC("tp/syscalls/sys_enter_getppid")
int arena_first_inc(void *ctx) {
	arena_first[0]++;
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
