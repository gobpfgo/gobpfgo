// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>
#include <bpf_endian.h>

// Both programs count the IPv4 UDP datagrams sent to TARGET_PORT, the port
// the tests send one datagram to on the loopback interface, and let every
// packet through. A datagram crosses loopback egress and then ingress, and
// at both hooks the packet starts at the Ethernet header.

#define ETH_HLEN 14
#define ETH_P_IP 0x0800
#define IPPROTO_UDP 17
#define TARGET_PORT 4242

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

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} counts SEC(".maps");

// count_datagram counts the packet when it is an IPv4 UDP datagram without
// IP options to TARGET_PORT.
static void count_datagram(struct __sk_buff *skb) {
	void *data     = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct ipv4_hdr *ip;
	struct udp_hdr *udp;
	__u32 key = 0;
	__u64 *value;

	if (skb->protocol != bpf_htons(ETH_P_IP))
		return;

	ip  = data + ETH_HLEN;
	udp = (void *)(ip + 1);
	if ((void *)(udp + 1) > data_end)
		return;

	if (ip->version_ihl != 0x45 || ip->protocol != IPPROTO_UDP || udp->dest != bpf_htons(TARGET_PORT))
		return;

	value = bpf_map_lookup_elem(&counts, &key);
	if (value)
		__sync_fetch_and_add(value, 1);
}

SEC("tcx/ingress")
int tcx_ingress(struct __sk_buff *skb) {
	count_datagram(skb);
	return TCX_PASS;
}

SEC("tcx/egress")
int tcx_egress(struct __sk_buff *skb) {
	count_datagram(skb);
	return TCX_PASS;
}

char LICENSE[] SEC("license") = "GPL";
