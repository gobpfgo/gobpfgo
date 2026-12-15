// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>

/* The definition of the global __arena variable link_arena_bss_use.bpf.c
 * declares, in .bss.addr_space.1, the zero-initialized arena section, where
 * the declaration's .addr_space.1 does not match it.
 */
#define __arena __attribute__((address_space(1)))

__u64 __arena arena_big[8] SEC(".bss.addr_space.1");

SEC("tp/syscalls/sys_enter_getppid")
int arena_def(void *ctx) {
	arena_big[0]++;
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
