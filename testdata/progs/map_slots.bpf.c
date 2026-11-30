// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>

/* Maps whose definitions initialize slots with their values member, which
 * libbpf fills when it loads the object. Slot 0 of outer_array holds
 * inner_array, a map of the object declared before it, so it is created
 * first. Slots 0 and 2 of jump_table hold slot_target, and slot 1 stays
 * empty. The Makefile also builds map_slots_manual.bpf.o with
 * -DMAP_SLOTS_MANUAL, where slot_target is in a '!' section: it is MANUAL,
 * so the object load cannot fill jump_table unless the program was loaded
 * first.
 */

struct inner {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
};

struct inner inner_array SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, 1);
	__type(key, __u32);
	__array(values, struct inner);
} outer_array SEC(".maps") = {
	.values = {[0] = &inner_array},
};

#ifdef MAP_SLOTS_MANUAL
#define SLOT_TARGET_SEC "!xdp"
#else
#define SLOT_TARGET_SEC "xdp"
#endif

SEC(SLOT_TARGET_SEC)
int slot_target(struct xdp_md *ctx) {
	return 0;
}

struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 3);
	__uint(key_size, sizeof(__u32));
	__array(values, int(struct xdp_md *));
} jump_table SEC(".maps") = {
	.values = {[0] = (void *)&slot_target, [2] = (void *)&slot_target},
};

char LICENSE[] SEC("license") = "GPL";
