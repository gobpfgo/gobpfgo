// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>

/* A pointer stored in a global __arena variable, which clang emits as an
 * R_BPF_64_ABS64 relocation against the variable it points to: the store
 * holds the variable's offset in .addr_space.1, and the load turns it into
 * an address in the mapped arena. arena_rw reads through the pointer and
 * counts what it found. arena_ptr_bad_reloc.bpf.c stores a pointer outside
 * the arena, which libbpf refuses at open.
 */
#define __arena __attribute__((address_space(1)))

struct {
	__uint(type, BPF_MAP_TYPE_ARENA);
	__uint(map_flags, BPF_F_MMAPABLE);
	__uint(max_entries, 2);
} arena SEC(".maps");

__u64 __arena arena_counter      = 40;
__u64 __arena *__arena arena_ptr = &arena_counter;

/* target_tgid limits the program to the test's process. */
const volatile __u32 target_tgid;

__u64 seen_value;
__u64 runs;

SEC("tp/syscalls/sys_enter_getppid")
int arena_rw(void *ctx) {
	if ((bpf_get_current_pid_tgid() >> 32) != target_tgid)
		return 0;

	seen_value = *arena_ptr;
	runs++;
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
