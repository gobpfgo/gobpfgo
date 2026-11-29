// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>

/* Map definitions whose values member libbpf refuses at open. The Makefile
 * builds one object per case, map_in_map_err_<case>.bpf.o, with
 * -DMIM_CASE_<case>; each object has the one definition of its case.
 */

struct inner_array {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
};

#if defined(MIM_CASE_not_last)
/* values must be the definition's last member. A flexible array cannot
 * come first, but a zero-length array, which clang also emits with no
 * elements, can.
 */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	struct inner_array *values[0];
	__uint(max_entries, 1);
} refused SEC(".maps");
#elif defined(MIM_CASE_hash)
/* Only a map of maps or a program array may have values. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1);
	__type(key, __u32);
	__array(values, struct inner_array);
} refused SEC(".maps");
#elif defined(MIM_CASE_value_size)
/* A map of maps stores a 4-byte descriptor. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, 1);
	__uint(value_size, 8);
	__array(values, struct inner_array);
} refused SEC(".maps");
#elif defined(MIM_CASE_sized)
/* values must be a zero-sized array. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, 1);
	struct inner_array *values[1];
} refused SEC(".maps");
#elif defined(MIM_CASE_not_ptr)
/* values must be an array of pointers. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, 1);
	struct inner_array values[];
} refused SEC(".maps");
#elif defined(MIM_CASE_inner_int)
/* A map of maps' values must point to a struct. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, 1);
	__array(values, int);
} refused SEC(".maps");
#elif defined(MIM_CASE_prog_struct)
/* A program array's values must point to a function prototype. */
struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 1);
	__uint(key_size, sizeof(__u32));
	__array(values, struct inner_array);
} refused SEC(".maps");
#elif defined(MIM_CASE_nested)
/* An inner map cannot hold maps itself. */
struct inner_of_maps {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, 1);
	__array(values, struct inner_array);
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, 1);
	__array(values, struct inner_of_maps);
} refused SEC(".maps");
#elif defined(MIM_CASE_inner_untyped)
/* The inner map needs a type. */
struct inner_untyped {
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, 1);
	__array(values, struct inner_untyped);
} refused SEC(".maps");
#elif defined(MIM_CASE_inner_pinned)
/* The inner map cannot be pinned. */
struct inner_pinned {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, 1);
	__array(values, struct inner_pinned);
} refused SEC(".maps");
#else
#error "build with -DMIM_CASE_<case>"
#endif

char LICENSE[] SEC("license") = "GPL";
