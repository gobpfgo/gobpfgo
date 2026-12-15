// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>

/* A pointer in arena to a static __arena variable. clang relocates it
 * against the .addr_space.1 section symbol and stores the variable's
 * offset in the section in place, so the static linker adds where this
 * object's .addr_space.1 lands in the output.
 */
#define __arena __attribute__((address_space(1)))

__u64 __arena arena_other         = 5;
static __u64 __arena arena_hidden = 7;
__u64 __arena *__arena hidden_ptr = &arena_hidden;

SEC("tp/syscalls/sys_enter_getppid")
int arena_hidden_inc(void *ctx) {
	(*hidden_ptr)++;
	arena_other++;
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
