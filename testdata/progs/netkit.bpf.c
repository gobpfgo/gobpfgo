// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <linux/if_link.h>
#include <bpf_helpers.h>

// The programs let every packet through, so attaching them to a netkit pair
// does not change its traffic. The tests attach and check the links only.

SEC("netkit/primary")
int netkit_primary(struct __sk_buff *skb) {
	return NETKIT_PASS;
}

SEC("netkit/peer")
int netkit_peer(struct __sk_buff *skb) {
	return NETKIT_PASS;
}

char LICENSE[] SEC("license") = "GPL";
