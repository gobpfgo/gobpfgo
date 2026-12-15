// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>

/* Global __arena variables live in the .addr_space.1 section, which clang
 * emits for address space 1. The ARENA map declared in .maps takes the
 * section image as its initial value, and the load copies it into the
 * mapped arena: at the end of the arena's two pages on kernels that take a
 * full-range ld_imm64 offset, at its start otherwise. arena_rw reads and
 * writes the variables, arena_static through the section symbol, and
 * count_runs references no arena variable at all.
 *
 * arena_big is in .bss.addr_space.1, a SHT_NOBITS section with no bytes in
 * the file, which the open appends to the image as zeros after
 * .addr_space.1, at the section's alignment. arena_big_ptr, in
 * .addr_space.1, points into it, so arena_rw writes arena_big[1] through
 * the variable's own relocation and reads it back through the pointer.
 */
#define __arena __attribute__((address_space(1)))

struct {
	__uint(type, BPF_MAP_TYPE_ARENA);
	__uint(map_flags, BPF_F_MMAPABLE);
	__uint(max_entries, 2);
} arena SEC(".maps");

__u64 __arena arena_counter   = 40;
__u32 __arena arena_values[4] = {1, 2, 3, 4};
__u64 __arena arena_zero;
static __u64 __arena arena_static = 7;
__u64 __arena arena_big[3] SEC(".bss.addr_space.1");
__u64 __arena *__arena arena_big_ptr = &arena_big[1];

/* target_tgid limits both programs to the test's process. */
const volatile __u32 target_tgid;

__u64 seen_counter;
__u64 seen_sum;
__u64 seen_big;
__u64 runs;

static int is_target(void) {
	return (bpf_get_current_pid_tgid() >> 32) == target_tgid;
}

SEC("tp/syscalls/sys_enter_getppid")
int arena_rw(void *ctx) {
	if (!is_target())
		return 0;

	seen_counter = arena_counter;
	seen_sum     = arena_values[0] + arena_values[1] + arena_values[2] + arena_values[3] + arena_static;
	arena_counter += 2;
	arena_values[3] = 0x55;
	arena_zero      = 0xabcd;
	arena_static++;
	arena_big[1] = 0x99;
	seen_big     = *arena_big_ptr;
	return 0;
}

SEC("tp/syscalls/sys_enter_getppid")
int count_runs(void *ctx) {
	if (is_target())
		runs++;

	return 0;
}

char LICENSE[] SEC("license") = "GPL";
