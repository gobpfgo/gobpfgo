// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>

// The program counts the packets of DATAGRAM_LEN bytes, the length of the
// IPv4 UDP datagram the tests send to the loopback address: a 20-byte IPv4
// header, an 8-byte UDP header and a 77-byte payload. At an IPv4 hook the
// packet starts at the IP header. It accepts every packet.
//
// The context and the socket buffer are kernel types, so their fields are
// relocated against the kernel BTF.

#define NF_ACCEPT 1
#define DATAGRAM_LEN 105

struct sk_buff {
	unsigned int len;
} __attribute__((preserve_access_index));

struct bpf_nf_ctx {
	struct sk_buff *skb;
} __attribute__((preserve_access_index));

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} counts SEC(".maps");

SEC("netfilter")
int nf_local_out(struct bpf_nf_ctx *ctx) {
	__u32 key = 0;
	__u64 *value;

	if (ctx->skb->len != DATAGRAM_LEN)
		return NF_ACCEPT;

	value = bpf_map_lookup_elem(&counts, &key);
	if (value)
		__sync_fetch_and_add(value, 1);

	return NF_ACCEPT;
}

char LICENSE[] SEC("license") = "GPL";
