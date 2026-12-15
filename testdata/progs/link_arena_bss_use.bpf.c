// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>

/* An extern global __arena variable declared without a section attribute,
 * which clang puts in the .addr_space.1 BTF DATASEC.
 * link_arena_bss_def.bpf.c defines it in .bss.addr_space.1, so the static
 * linker refuses the pair in either order with a section mismatch.
 */
#define __arena __attribute__((address_space(1)))

extern __u64 __arena arena_big[8];

SEC("tp/syscalls/sys_enter_getppid")
int arena_use(void *ctx) {
	arena_big[1]++;
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
