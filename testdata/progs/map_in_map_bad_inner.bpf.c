// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>

/* An array of maps whose inner map template has no entries, which the
 * kernel refuses, so the load fails creating the inner map, before the
 * outer map. The template declares sizes rather than BTF types, so the
 * kernel refuses it once, without a retry without BTF.
 */
struct empty_array {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 0);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(__u32));
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, 1);
	__uint(key_size, sizeof(__u32));
	__array(values, struct empty_array);
} bad_outer SEC(".maps");

char LICENSE[] SEC("license") = "GPL";
