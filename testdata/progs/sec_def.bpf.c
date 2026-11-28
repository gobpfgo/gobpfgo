// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>

// The section names of this object cover the matching rules of the SEC
// table. The sec oracle scenario only opens it, so the programs are empty
// and never loaded.
#define SEC_PROG(name, sec) \
	SEC(sec) \
	int name(void *ctx) { \
		return 0; \
	}

// A '+' entry alone: the bare section matches the name without the '+'.
SEC_PROG(sec_kprobe_bare, "kprobe")
SEC_PROG(sec_kprobe_multi_bare, "kprobe.multi")
SEC_PROG(sec_kretprobe_multi_bare, "kretprobe.multi")
SEC_PROG(sec_ksyscall_bare, "ksyscall")
SEC_PROG(sec_uprobe_s_bare, "uprobe.s")
SEC_PROG(sec_uprobe_multi_bare, "uprobe.multi")
SEC_PROG(sec_usdt_bare, "usdt")
SEC_PROG(sec_tp_bare, "tp")
SEC_PROG(sec_raw_tp_bare, "raw_tp")
SEC_PROG(sec_fentry_bare, "fentry")
SEC_PROG(sec_fentry_multi_bare, "fentry.multi")

// A '+' entry followed by '/' and a target.
SEC_PROG(sec_kprobe_target, "kprobe/do_sys_openat2")
SEC_PROG(sec_kprobe_multi_target, "kprobe.multi/do_sys_open*")
SEC_PROG(sec_uprobe_multi_s_target, "uprobe.multi.s/usdt_loop_target:loop_site_?")
SEC_PROG(sec_tp_s_target, "tp.s/syscalls/sys_enter_openat")
SEC_PROG(sec_raw_tp_w_target, "raw_tp.w/sys_enter")
SEC_PROG(sec_lsm_s_target, "lsm.s/file_open")
SEC_PROG(sec_fentry_multi_target, "fentry.multi/do_sys_open*")
SEC_PROG(sec_fentry_multi_s_target, "fentry.multi.s/do_sys_open*")
SEC_PROG(sec_fexit_multi_target, "fexit.multi/do_sys_open*")
SEC_PROG(sec_fexit_multi_s_target, "fexit.multi.s/do_sys_open*")
SEC_PROG(sec_fsession_multi_target, "fsession.multi/do_sys_open*")
SEC_PROG(sec_fsession_multi_s_target, "fsession.multi.s/do_sys_open*")

// A '+' name followed by anything but '/' matches no entry.
SEC_PROG(sec_ksyscallx, "ksyscallx")
SEC_PROG(sec_kprobe_multix, "kprobe.multix")

// Exact entries match only themselves.
SEC_PROG(sec_tc_ingress, "tc/ingress")
SEC_PROG(sec_tc_egress, "tc/egress")
SEC_PROG(sec_tcx_ingress, "tcx/ingress")
SEC_PROG(sec_tcx_egress, "tcx/egress")
SEC_PROG(sec_tc, "tc")
SEC_PROG(sec_classifier, "classifier")
SEC_PROG(sec_action, "action")
SEC_PROG(sec_netkit_primary, "netkit/primary")
SEC_PROG(sec_netkit_peer, "netkit/peer")
SEC_PROG(sec_xdp, "xdp")
SEC_PROG(sec_cgroup_skb, "cgroup/skb")
SEC_PROG(sec_netfilter, "netfilter")

// An exact name with more after it matches no entry.
SEC_PROG(sec_tc_other, "tc/other")
SEC_PROG(sec_xdp_other, "xdp/other")
SEC_PROG(sec_netfilter_other, "netfilterx")

char LICENSE[] SEC("license") = "GPL";
