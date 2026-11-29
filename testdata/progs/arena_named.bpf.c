// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>

/* An ARENA map and a variable in a section named .arena, which is not the
 * arena section: global __arena variables are in .addr_space.1. The open
 * skips .arena like any unknown data section, so the ARENA map has no
 * initial value, and the load maps an arena without globals. No program
 * references named_counter.
 */
struct {
	__uint(type, BPF_MAP_TYPE_ARENA);
	__uint(map_flags, BPF_F_MMAPABLE);
	__uint(max_entries, 1);
} arena SEC(".maps");

__u64 named_counter SEC(".arena") = 1;

char LICENSE[] SEC("license") = "GPL";
