// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>

/* Maps of maps whose inner map templates come from their definitions.
 * outer_array and outer_hash share an array of one u32 as their template;
 * read_inner looks up slot 0 of each, then element 0 of the inner map it
 * finds there, and copies that value into result, at 0 for the array and
 * 1 for the hash. outer_unused, whose template is a hash, is not
 * referenced, so it can be left out of the load. jump_table is a program
 * array whose values member gives it its 4-byte value size.
 */
struct inner_array {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, 2);
	__type(key, __u32);
	__array(values, struct inner_array);
} outer_array SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH_OF_MAPS);
	__uint(max_entries, 2);
	__type(key, __u32);
	__array(values, struct inner_array);
} outer_hash SEC(".maps");

struct inner_hash {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, __u64);
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, 1);
	__uint(key_size, sizeof(__u32));
	__array(values, struct inner_hash);
} outer_unused SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 1);
	__uint(key_size, sizeof(__u32));
	__array(values, int(void *));
} jump_table SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, __u32);
} result SEC(".maps");

/* target_tgid limits read_inner to the test's process. */
const volatile __u32 target_tgid;

/* copy_inner copies element 0 of the inner map in slot 0 of outer into
 * result at slot. It is a macro so the verifier sees which outer map each
 * lookup reads.
 */
#define copy_inner(outer, slot) \
	do { \
		__u32 key = 0, out = (slot), *value; \
		void *inner; \
\
		inner = bpf_map_lookup_elem(outer, &key); \
		if (!inner) \
			break; \
\
		value = bpf_map_lookup_elem(inner, &key); \
		if (value) \
			bpf_map_update_elem(&result, &out, value, BPF_ANY); \
	} while (0)

SEC("tp/syscalls/sys_enter_getppid")
int read_inner(void *ctx) {
	if ((bpf_get_current_pid_tgid() >> 32) != target_tgid)
		return 0;

	copy_inner(&outer_array, 0);
	copy_inner(&outer_hash, 1);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
