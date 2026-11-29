// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>

/* Maps with a NUMA node and map_extra. numa is a hash on node 0, which the
 * kernel reads because of BPF_F_NUMA_NODE; numa_far asks for node 3 without
 * the flag, so the kernel ignores the node. bloom gives its map_extra, the
 * number of hash functions, as __uint does, a pointer to an array, and
 * bloom_ulong as __ulong does, an enum of one value. far_arena's map_extra
 * needs 64 bits, so its enum is an enum64; the tests leave it out of the
 * load, where libbpf maps the arena at that address. bpf_helpers.h pastes
 * __COUNTER__ unexpanded into the enumerator's name, so a second __ulong in
 * one file redefines it, and far_arena spells its enum out.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, __u32);
	__uint(map_flags, BPF_F_NUMA_NODE);
	__uint(numa_node, 0);
} numa SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, __u32);
	__uint(numa_node, 3);
} numa_far SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_BLOOM_FILTER);
	__uint(max_entries, 16);
	__type(value, __u32);
	__uint(map_extra, 3);
} bloom SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_BLOOM_FILTER);
	__uint(max_entries, 16);
	__type(value, __u32);
	__ulong(map_extra, 5);
} bloom_ulong SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARENA);
	__uint(map_flags, BPF_F_MMAPABLE);
	__uint(max_entries, 1);
	enum { FAR_ARENA_EXTRA = 1ull << 44 } map_extra;
} far_arena SEC(".maps");

char LICENSE[] SEC("license") = "GPL";
