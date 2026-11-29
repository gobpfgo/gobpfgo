// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>
#include <bpf_endian.h>

// Two XDP programs for the link update test. Each counts the IPv4 UDP
// datagrams sent to TARGET_PORT in its own map and lets every packet
// through, so the test can tell which program the link runs. On the
// loopback interface generic XDP sees a datagram once, on ingress, with an
// Ethernet header in front.

#define ETH_HLEN 14
#define ETH_P_IP 0x0800
#define IPPROTO_UDP 17
#define TARGET_PORT 4242

struct eth_hdr {
	__u8 dest[6];
	__u8 source[6];
	__u16 proto;
};

struct ipv4_hdr {
	__u8 version_ihl;
	__u8 tos;
	__u16 tot_len;
	__u16 id;
	__u16 frag_off;
	__u8 ttl;
	__u8 protocol;
	__u16 check;
	__u32 saddr;
	__u32 daddr;
};

struct udp_hdr {
	__u16 source;
	__u16 dest;
	__u16 len;
	__u16 check;
};

struct counter {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
};

struct counter first_counts SEC(".maps");
struct counter second_counts SEC(".maps");

// is_target reports whether the packet is an IPv4 UDP datagram without IP
// options to TARGET_PORT.
static __always_inline int is_target(struct xdp_md *ctx) {
	void *data          = (void *)(long)ctx->data;
	void *data_end      = (void *)(long)ctx->data_end;
	struct eth_hdr *eth = data;
	struct ipv4_hdr *ip = data + ETH_HLEN;
	struct udp_hdr *udp = (void *)(ip + 1);

	if ((void *)(udp + 1) > data_end)
		return 0;

	return eth->proto == bpf_htons(ETH_P_IP) && ip->version_ihl == 0x45 && ip->protocol == IPPROTO_UDP && udp->dest == bpf_htons(TARGET_PORT);
}

static __always_inline void count(void *counts) {
	__u32 key = 0;
	__u64 *value;

	value = bpf_map_lookup_elem(counts, &key);
	if (value)
		__sync_fetch_and_add(value, 1);
}

SEC("xdp")
int xdp_count_first(struct xdp_md *ctx) {
	if (is_target(ctx))
		count(&first_counts);
	return XDP_PASS;
}

SEC("xdp")
int xdp_count_second(struct xdp_md *ctx) {
	if (is_target(ctx))
		count(&second_counts);
	return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
