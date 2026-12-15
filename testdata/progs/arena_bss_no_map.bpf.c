// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>

/* A global __arena variable only in .bss.addr_space.1, the zero-initialized
 * arena section, and a .maps section without an ARENA map: the open fails
 * with ENOENT, as for a variable in .addr_space.1, before it looks at the
 * relocations.
 */
#define __arena __attribute__((address_space(1)))

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} counts SEC(".maps");

__u64 __arena arena_zero SEC(".bss.addr_space.1");

SEC("tp/syscalls/sys_enter_getppid")
int arena_inc(void *ctx) {
	arena_zero++;
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
