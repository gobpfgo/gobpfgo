// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>

// The xdp.frags section loads its program with BPF_F_XDP_HAS_FRAGS; xdp.bpf.c
// has the same program in the xdp section, without the flag.
SEC("xdp.frags")
int xdp_frags_pass(struct xdp_md *ctx) {
	return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
