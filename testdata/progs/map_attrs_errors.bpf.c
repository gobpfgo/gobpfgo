// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>

/* Map definitions whose pinning, numa_node or map_extra member libbpf
 * refuses at open, one per MA_CASE_<case>. Each refused map is otherwise a
 * valid array.
 */
#define ARRAY_DEF \
	__uint(type, BPF_MAP_TYPE_ARRAY); \
	__uint(max_entries, 1); \
	__type(key, __u32); \
	__type(value, __u32)

struct {
	ARRAY_DEF;
#if defined(MA_CASE_pinning_value)
	/* Only LIBBPF_PIN_NONE and LIBBPF_PIN_BY_NAME exist. */
	__uint(pinning, 2);
#elif defined(MA_CASE_numa_ulong)
	/* numa_node takes only the pointer form of __uint. */
	__ulong(numa_node, 0);
#elif defined(MA_CASE_extra_int)
	/* map_extra must be a pointer, an enum or an enum64. */
	int map_extra;
#elif defined(MA_CASE_extra_pair)
	/* An enum for map_extra must have exactly one value. */
	enum { MA_EXTRA_A = 1, MA_EXTRA_B = 2 } map_extra;
#elif defined(MA_CASE_extra_ptr)
	/* A pointer for map_extra must point to an array. */
	int *map_extra;
#else
#error "build with -DMA_CASE_<case>"
#endif
} refused SEC(".maps");

char LICENSE[] SEC("license") = "GPL";
