// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>

/* A socket filter for the bpf_program__set_insns tests. It keeps the first
 * SOCK_LEN bytes of each datagram its socket receives, so a test that
 * rewrites the immediate of its return value sees the new length in what
 * the socket delivers.
 */
#define SOCK_LEN 4

SEC("socket")
int sock_len(struct __sk_buff *skb) {
	return SOCK_LEN;
}

char LICENSE[] SEC("license") = "GPL";
