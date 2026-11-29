// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include "tcp_cc.h"

// gobpfgo_extra is not a member of the kernel's struct and is set, so the
// load refuses the map before it creates anything.
struct tcp_congestion_ops___missing {
	__u32 (*ssthresh)(struct sock *sk);
	void (*cong_avoid)(struct sock *sk, __u32 ack, __u32 acked);
	__u32 (*undo_cwnd)(struct sock *sk);
	__u64 gobpfgo_extra;
	char name[16];
};

SEC(".struct_ops")
struct tcp_congestion_ops___missing gobpfgo_cc_bad = {
	.ssthresh      = (void *)gobpfgo_ssthresh,
	.cong_avoid    = (void *)gobpfgo_cong_avoid,
	.undo_cwnd     = (void *)gobpfgo_undo_cwnd,
	.gobpfgo_extra = 1,
	.name          = "gobpfgo_cc_bad",
};

char LICENSE[] SEC("license") = "GPL";
