// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>

/* Global __arena variables in an object without a .maps section. The open
 * only checks for an ARENA map when the object has a .maps section, so it
 * reaches the relocations, and the first reference to arena_counter has no
 * arena map to resolve to: LIBBPF_ERRNO__RELOC.
 */
#define __arena __attribute__((address_space(1)))

__u64 __arena arena_counter = 1;

SEC("tp/syscalls/sys_enter_getppid")
int arena_inc(void *ctx) {
	arena_counter++;
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
