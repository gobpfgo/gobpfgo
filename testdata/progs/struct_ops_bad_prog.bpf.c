// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include "tcp_cc.h"

// The map's ssthresh points to an XDP program, so the open refuses the
// object: a struct_ops member takes only a struct_ops program.
SEC("xdp")
int gobpfgo_xdp(struct xdp_md *ctx) {
	return XDP_PASS;
}

SEC(".struct_ops")
struct tcp_congestion_ops gobpfgo_cc_xdp = {
	.ssthresh   = (void *)gobpfgo_xdp,
	.cong_avoid = (void *)gobpfgo_cong_avoid,
	.undo_cwnd  = (void *)gobpfgo_undo_cwnd,
	.name       = "gobpfgo_cc_xdp",
};

char LICENSE[] SEC("license") = "GPL";
