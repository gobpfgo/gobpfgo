// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include "tcp_cc.h"

// gobpfgo_cc is the congestion control the tests register through the map
// value, without a link, which every kernel since 5.6 supports.
SEC(".struct_ops")
struct tcp_congestion_ops gobpfgo_cc = {
	.ssthresh   = (void *)gobpfgo_ssthresh,
	.cong_avoid = (void *)gobpfgo_cong_avoid,
	.undo_cwnd  = (void *)gobpfgo_undo_cwnd,
	.init       = (void *)gobpfgo_init,
	.name       = "gobpfgo_cc",
};

// A flavor of the struct with two members the kernel lacks. Both are zero,
// so the loader skips them. Its programs are gobpfgo_cc's, for the same
// members of the same kernel struct, which is the reuse the loader allows.
struct tcp_congestion_ops___gobpfgo {
	__u32 (*ssthresh)(struct sock *sk);
	void (*cong_avoid)(struct sock *sk, __u32 ack, __u32 acked);
	__u32 (*undo_cwnd)(struct sock *sk);
	void (*gobpfgo_cb)(struct sock *sk);
	__u64 gobpfgo_extra;
	char name[16];
};

SEC(".struct_ops")
struct tcp_congestion_ops___gobpfgo gobpfgo_cc_fl = {
	.ssthresh   = (void *)gobpfgo_ssthresh,
	.cong_avoid = (void *)gobpfgo_cong_avoid,
	.undo_cwnd  = (void *)gobpfgo_undo_cwnd,
	.name       = "gobpfgo_cc_fl",
};

// gobpfgo_cc_off is not created, because its section starts with '?'. Only
// it references gobpfgo_cong_avoid_off, so that program is not loaded; the
// programs it shares with the maps above are.
SEC("struct_ops/gobpfgo_cong_avoid_off")
void BPF_PROG(gobpfgo_cong_avoid_off, struct sock *sk, __u32 ack, __u32 acked) {
}

SEC("?.struct_ops")
struct tcp_congestion_ops gobpfgo_cc_off = {
	.ssthresh   = (void *)gobpfgo_ssthresh,
	.cong_avoid = (void *)gobpfgo_cong_avoid_off,
	.undo_cwnd  = (void *)gobpfgo_undo_cwnd,
	.name       = "gobpfgo_cc_off",
};

char LICENSE[] SEC("license") = "GPL";
