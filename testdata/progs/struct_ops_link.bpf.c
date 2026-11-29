// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include "tcp_cc.h"

// gobpfgo_cc_link is registered by a BPF_STRUCT_OPS link, from Linux 6.4,
// and unregistered when the link is closed.
SEC(".struct_ops.link")
struct tcp_congestion_ops gobpfgo_cc_link = {
	.ssthresh   = (void *)gobpfgo_ssthresh,
	.cong_avoid = (void *)gobpfgo_cong_avoid,
	.undo_cwnd  = (void *)gobpfgo_undo_cwnd,
	.init       = (void *)gobpfgo_init,
	.name       = "gobpfgo_cc_link",
};

// gobpfgo_cc_link2 is a second map of the same congestion control, which a
// link of gobpfgo_cc_link can be updated to: the kernel replaces a
// registered congestion control only with one of the same name.
SEC(".struct_ops.link")
struct tcp_congestion_ops gobpfgo_cc_link2 = {
	.ssthresh   = (void *)gobpfgo_ssthresh,
	.cong_avoid = (void *)gobpfgo_cong_avoid,
	.undo_cwnd  = (void *)gobpfgo_undo_cwnd,
	.init       = (void *)gobpfgo_init,
	.name       = "gobpfgo_cc_link",
};

char LICENSE[] SEC("license") = "GPL";
