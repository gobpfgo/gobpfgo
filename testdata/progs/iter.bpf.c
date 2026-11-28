// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>

// The iterator metadata and the map, with the members the program reads.
// CO-RE relocates them against vmlinux.
struct bpf_iter_meta {
	struct seq_file *seq;
} __attribute__((preserve_access_index));

struct bpf_map {
	__u32 id;
} __attribute__((preserve_access_index));

// The context of the bpf_map iterator. The kernel wraps both members in an
// anonymous union, so CO-RE relocates the member offsets against vmlinux.
struct bpf_iter__bpf_map {
	struct bpf_iter_meta *meta;
	struct bpf_map *map;
} __attribute__((preserve_access_index));

// counts counts the maps the iterator visited.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} counts SEC(".maps");

// dump_bpf_map writes one record per map, the map id as a native-endian
// 32-bit value, so reading the iterator returns the ids of every map.
SEC("iter/bpf_map")
int dump_bpf_map(struct bpf_iter__bpf_map *ctx) {
	struct bpf_map *map = ctx->map;
	__u32 key           = 0;
	__u64 *value;
	__u32 id;

	if (!map)
		return 0;

	value = bpf_map_lookup_elem(&counts, &key);
	if (value)
		__sync_fetch_and_add(value, 1);

	id = map->id;
	bpf_seq_write(ctx->meta->seq, &id, sizeof(id));
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
