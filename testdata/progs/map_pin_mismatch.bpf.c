// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>

/* Pinned maps for the definition mismatch test. fresh comes first and has
 * no map pinned under the pin root, so the load creates and pins it;
 * pinned has the name of map_pin.bpf.o's pinned map with 8 entries instead
 * of 4, so the load refuses the map pinned there and unpins fresh again.
 */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} fresh SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 8);
	__type(key, __u32);
	__type(value, __u64);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} pinned SEC(".maps");

char LICENSE[] SEC("license") = "GPL";
