// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>

/* An ARENA map of one page and 4097 bytes of global __arena variables,
 * which round up to two pages: the open succeeds and the load fails with
 * E2BIG before it creates anything.
 */
#define __arena __attribute__((address_space(1)))

struct {
	__uint(type, BPF_MAP_TYPE_ARENA);
	__uint(map_flags, BPF_F_MMAPABLE);
	__uint(max_entries, 1);
} arena SEC(".maps");

__u8 __arena arena_bytes[4097] = {1};

SEC("tp/syscalls/sys_enter_getppid")
int arena_inc(void *ctx) {
	arena_bytes[4096]++;
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
