// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>

// The programs of a struct_ops map load and unload together, so libbpf
// refuses this object at open: its struct_ops program is marked for manual
// loading. The sec oracle scenario only opens it.
SEC("xdp")
int sec_xdp(void *ctx) {
	return 0;
}

SEC("!struct_ops/init")
int sec_struct_ops_manual(void *ctx) {
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
