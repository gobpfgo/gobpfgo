// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#ifndef GOBPFGO_TCP_CC_H
#define GOBPFGO_TCP_CC_H

#include <linux/bpf.h>
#include <bpf_helpers.h>
#include <bpf_tracing.h>

/*
 * A minimal TCP congestion control for the struct_ops fixtures. The kernel
 * registers a tcp_congestion_ops only when it has a name, ssthresh,
 * undo_cwnd and cong_avoid. The local struct lists the members the fixtures
 * set; the loader matches them by name with the kernel's struct, so their
 * order and the kernel members it leaves out do not matter.
 */

struct sock;

struct tcp_congestion_ops {
	__u32 (*ssthresh)(struct sock *sk);
	void (*cong_avoid)(struct sock *sk, __u32 ack, __u32 acked);
	__u32 (*undo_cwnd)(struct sock *sk);
	void (*init)(struct sock *sk);
	__u32 flags;
	char name[16];
};

/* init_calls counts the connections that started with gobpfgo_init. */
__u64 init_calls;

SEC("struct_ops/gobpfgo_ssthresh")
__u32 BPF_PROG(gobpfgo_ssthresh, struct sock *sk) {
	return 2;
}

SEC("struct_ops/gobpfgo_cong_avoid")
void BPF_PROG(gobpfgo_cong_avoid, struct sock *sk, __u32 ack, __u32 acked) {
}

SEC("struct_ops/gobpfgo_undo_cwnd")
__u32 BPF_PROG(gobpfgo_undo_cwnd, struct sock *sk) {
	return 10;
}

SEC("struct_ops/gobpfgo_init")
void BPF_PROG(gobpfgo_init, struct sock *sk) {
	__sync_fetch_and_add(&init_calls, 1);
}

#endif
