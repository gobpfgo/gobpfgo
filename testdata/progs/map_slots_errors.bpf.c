// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>

/* Map definitions and slot initializers libbpf refuses at open. The
 * Makefile builds one object per case, map_slots_err_<case>.bpf.o, with
 * -DMS_CASE_<case>; each object has the one definition of its case. The
 * prog_sec object opens as built: a test renames a symbol in it to make the
 * refusal.
 */

struct inner {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
};

#if defined(MS_CASE_unknown)
/* A member libbpf does not know, which only relaxed_maps lets through. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
	__uint(unknown, 1);
} refused SEC(".maps");
#elif defined(MS_CASE_inner_unknown)
/* The inner map definition is parsed as strictly as its outer map's. */
struct inner_unknown {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
	__uint(unknown, 1);
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, 1);
	__type(key, __u32);
	__array(values, struct inner_unknown);
} refused SEC(".maps");
#elif defined(MS_CASE_array_values)
/* A plain array cannot have values. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__array(values, struct inner);
} refused SEC(".maps");
#elif defined(MS_CASE_key_conflict)
/* key_size comes first, so the key type is the one that conflicts. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1);
	__uint(key_size, sizeof(__u32));
	__type(key, __u64);
	__type(value, __u32);
} refused SEC(".maps");
#elif defined(MS_CASE_mim_prog)
/* A map of maps' slot must name a map of .maps, not a program. */
SEC("xdp")
int not_a_map(struct xdp_md *ctx) {
	return 0;
}

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, 1);
	__type(key, __u32);
	__array(values, struct inner);
} refused SEC(".maps") = {
	.values = {[0] = (void *)&not_a_map},
};
#elif defined(MS_CASE_mim_data)
/* Nor a global variable. */
__u32 not_a_map;

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, 1);
	__type(key, __u32);
	__array(values, struct inner);
} refused SEC(".maps") = {
	.values = {[0] = (void *)&not_a_map},
};
#elif defined(MS_CASE_hash_key)
/* A hash of maps with slots needs a 4-byte key. */
struct inner inner_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH_OF_MAPS);
	__uint(max_entries, 1);
	__type(key, __u64);
	__array(values, struct inner);
} refused SEC(".maps") = {
	.values = {[0] = &inner_map},
};
#elif defined(MS_CASE_prog_subprog)
/* A program array's slot must name an entry-point program; a global .text
 * function is a subprogram.
 */
__attribute__((noinline)) int subprog(struct xdp_md *ctx) {
	return 0;
}

struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 1);
	__uint(key_size, sizeof(__u32));
	__array(values, int(struct xdp_md *));
} refused SEC(".maps") = {
	.values = {[0] = (void *)&subprog},
};
#elif defined(MS_CASE_prog_sec)
/* decoy's section comes before target's. Renaming the decoy symbol to
 * "target" makes the name find decoy's program first, in another section
 * than the slot's symbol.
 */
SEC("tc")
int decoy(struct __sk_buff *ctx) {
	return 0;
}

SEC("xdp")
int target(struct xdp_md *ctx) {
	return 0;
}

struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 1);
	__uint(key_size, sizeof(__u32));
	__array(values, int(struct xdp_md *));
} refused SEC(".maps") = {
	.values = {[0] = (void *)&target},
};
#else
#error "build with -DMS_CASE_<case>"
#endif

char LICENSE[] SEC("license") = "GPL";
