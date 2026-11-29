// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>
#include <bpf_tracing.h>

struct sock;

/*
 * bpf_tcp_ops is the kernel's TCP struct_ops that attaches to a cgroup,
 * from Linux 7.4, and runs for the sockets of the cgroup's tasks. The local
 * struct lists the member the fixture sets; the loader matches it by name
 * with the kernel's struct.
 */
struct bpf_tcp_ops {
	void (*connect)(struct sock *sk);
};

/*
 * connect_calls counts the connects each map's program saw: index 0 for
 * gobpfgo_tcp_ops, 1 for gobpfgo_tcp_ops2. It is the only variable of
 * .bss, so the counts are its first 16 bytes.
 */
__u64 connect_calls[2];

SEC("struct_ops/gobpfgo_tcp_connect")
void BPF_PROG(gobpfgo_tcp_connect, struct sock *sk) {
	__sync_fetch_and_add(&connect_calls[0], 1);
}

SEC("struct_ops/gobpfgo_tcp_connect2")
void BPF_PROG(gobpfgo_tcp_connect2, struct sock *sk) {
	__sync_fetch_and_add(&connect_calls[1], 1);
}

// gobpfgo_tcp_ops and gobpfgo_tcp_ops2 attach only through a cgroup link.
SEC(".struct_ops.link")
struct bpf_tcp_ops gobpfgo_tcp_ops = {
	.connect = (void *)gobpfgo_tcp_connect,
};

SEC(".struct_ops.link")
struct bpf_tcp_ops gobpfgo_tcp_ops2 = {
	.connect = (void *)gobpfgo_tcp_connect2,
};

char LICENSE[] SEC("license") = "GPL";
