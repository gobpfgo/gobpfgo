// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>

// The maps bpf_map__set_max_entries resizes: an array, and a ring buffer
// whose size the open and the setter round up to a power-of-2 multiple of
// the page size. No program uses them; the load creates them anyway.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, __u64);
} counts SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 5000);
} events SEC(".maps");

// verdict is the .rodata variable. xdp_rodata reads it, so the verifier
// lists the .rodata map among the program's maps; xdp_plain and the MANUAL
// xdp_manual do not, so only the load's BPF_PROG_BIND_MAP puts the map
// among theirs. No program reads custom, so only the bind puts the
// .rodata.custom map, also a read-only data map, among any program's maps.
// runs is in .data, which xdp_rodata uses and the bind leaves alone.
const volatile __u32 verdict                      = XDP_PASS;
const volatile __u32 custom SEC(".rodata.custom") = 3;
__u64 runs                                        = 1;

SEC("xdp")
int xdp_rodata(struct xdp_md *ctx) {
	runs++;
	if (verdict == XDP_DROP)
		return XDP_DROP;
	return XDP_PASS;
}

SEC("xdp")
int xdp_plain(struct xdp_md *ctx) {
	return XDP_PASS;
}

SEC("!xdp")
int xdp_manual(struct xdp_md *ctx) {
	return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
