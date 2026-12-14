// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>

/* An arena variable that holds the address of a global outside the arena,
 * which libbpf refuses at open: the relocation in .addr_space.1 against
 * .bss's arena_counter is not a pointer into the arena.
 */
#define __arena __attribute__((address_space(1)))

struct {
	__uint(type, BPF_MAP_TYPE_ARENA);
	__uint(map_flags, BPF_F_MMAPABLE);
	__uint(max_entries, 2);
} arena SEC(".maps");

__u64 __arena arena_counter = 40;
__u64 arena_counter_copy;

__u64 __arena arena_ptr = (__u64)&arena_counter_copy;

const volatile __u32 target_tgid;

SEC("tp/syscalls/sys_enter_getppid")
int arena_rw(void *ctx) {
	if ((bpf_get_current_pid_tgid() >> 32) != target_tgid)
		return 0;

	arena_counter += arena_ptr;
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
