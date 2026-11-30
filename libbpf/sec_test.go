// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestSecDefUprobeMulti(t *testing.T) {
	tests := []struct {
		section    string
		progType   BpfProgType
		attachType BpfAttachType
		flags      uint32
		ok         bool
	}{
		{"uprobe.multi", BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_MULTI, 0, true},
		{"uprobe.multi/path:func", BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_MULTI, 0, true},
		{"uprobe.multi.s", BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_MULTI, BPF_F_SLEEPABLE, true},
		{"uretprobe.multi", BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_MULTI, 0, true},
		{"uprobe.session", BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_SESSION, 0, true},
		{"uprobe.session.s/path", BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_SESSION, BPF_F_SLEEPABLE, true},
		{"uprobe/path:func", BPF_PROG_TYPE_KPROBE, BPF_ATTACH_TYPE_UNSPEC, 0, true},
		{"uprobe", BPF_PROG_TYPE_KPROBE, BPF_ATTACH_TYPE_UNSPEC, 0, true},
		{"not-a-section", 0, 0, 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.section, func(t *testing.T) {
			def, ok := findSecDef(tt.section)
			if ok != tt.ok {
				t.Fatalf("findSecDef(%q) ok = %v, want %v", tt.section, ok, tt.ok)
			}
			if !ok {
				return
			}
			if def.progType != tt.progType || def.attachType != tt.attachType || def.progFlags != tt.flags {
				t.Fatalf("findSecDef(%q) = %+v, want type %v attach %v flags %#x",
					tt.section, def, tt.progType, tt.attachType, tt.flags)
			}
		})
	}
}

// TestSecDefMatches checks each of libbpf's three section rules on a
// definition of its own: a name ending in '/' matches as a prefix, a name
// ending in '+' matches the bare name or the name followed by '/', and any
// other name matches exactly. It also checks the target each rule leaves
// and whether the section is bare.
func TestSecDefMatches(t *testing.T) {
	tests := []struct {
		sec, section string
		match        bool
		target       string
		bare         bool
	}{
		{"custom/", "custom/", true, "", false},
		{"custom/", "custom/x/y", true, "x/y", false},
		{"custom/", "custom", false, "", false},
		{"custom/", "customx/y", false, "", false},
		{"custom/", "x/custom/", false, "", false},

		{"kprobe+", "kprobe", true, "", true},
		{"kprobe+", "kprobe/", true, "", false},
		{"kprobe+", "kprobe/do_sys_openat2", true, "do_sys_openat2", false},
		{"kprobe+", "kprobe/a/b", true, "a/b", false},
		{"kprobe+", "kprobe.multi", false, "", false},
		{"kprobe+", "kprobe.multi/f", false, "", false},
		{"kprobe+", "kprobex", false, "", false},
		{"kprobe+", "kprob", false, "", false},
		{"kprobe+", "xkprobe", false, "", false},
		{"kprobe+", "", false, "", false},

		{"tcx/ingress", "tcx/ingress", true, "", false},
		{"tcx/ingress", "tcx/ingress/x", false, "", false},
		{"tcx/ingress", "tcx/ingressx", false, "", false},
		{"tcx/ingress", "tcx/ingres", false, "", false},
		{"tcx/ingress", "tcx", false, "", false},
	}
	for _, tt := range tests {
		d := secDef{sec: tt.sec}
		if got := d.matches(tt.section); got != tt.match {
			t.Errorf("%q matches %q = %v, want %v", tt.sec, tt.section, got, tt.match)
		}
		if !tt.match {
			continue
		}
		if target, bare := d.target(tt.section); target != tt.target || bare != tt.bare {
			t.Errorf("%q target of %q = %q, bare %v; want %q, %v", tt.sec, tt.section, target, bare, tt.target, tt.bare)
		}
	}
}

// TestFindSecDefFirstMatch checks that the first definition in table order
// wins when several match. libbpf's own entries never overlap, so the test
// uses a table of its own. It replaces the package table, so it must not
// run in parallel.
func TestFindSecDefFirstMatch(t *testing.T) {
	saved := secDefs
	t.Cleanup(func() { secDefs = saved })
	secDefs = []secDef{
		{sec: "a/", progType: BPF_PROG_TYPE_KPROBE},
		{sec: "a+", progType: BPF_PROG_TYPE_TRACEPOINT},
		{sec: "a/b", progType: BPF_PROG_TYPE_XDP},
	}

	tests := []struct {
		section string
		want    BpfProgType
	}{
		{"a/b", BPF_PROG_TYPE_KPROBE},
		{"a/x", BPF_PROG_TYPE_KPROBE},
		{"a", BPF_PROG_TYPE_TRACEPOINT},
	}
	for _, tt := range tests {
		def, ok := findSecDef(tt.section)
		if !ok || def.progType != tt.want {
			t.Errorf("findSecDef(%q) = %+v, %v; want type %v", tt.section, def, ok, tt.want)
		}
	}
	if def, ok := findSecDef("ab"); ok {
		t.Errorf("findSecDef(%q) = %+v, want no definition", "ab", def)
	}
}

// TestSecDefsReachable checks that every entry of the table is the first
// match for its own sections: the name for an exact entry, and the bare name
// and the name with a target for a '+' entry. An entry that an earlier one
// shadowed would fail, as would two entries with the same name.
func TestSecDefsReachable(t *testing.T) {
	for _, d := range secDefs {
		for _, section := range secDefSections(d) {
			got, ok := findSecDef(section)
			if !ok || got.sec != d.sec {
				t.Errorf("findSecDef(%q) = %q, %v; want %q", section, got.sec, ok, d.sec)
			}
		}
	}
}

// secDefSections returns sections that d matches: its name, for a '+'
// entry without the '+' and with a target as well.
func secDefSections(d secDef) []string {
	base, plus := strings.CutSuffix(d.sec, "+")
	if !plus {
		return []string{d.sec}
	}
	return []string{base, base + "/target"}
}

// libbpfSecDefFlags are the flags of an entry of libbpf's section table,
// enum sec_def_flags in src/libbpf.c.
type libbpfSecDefFlags uint32

const (
	SEC_NONE           libbpfSecDefFlags = 0
	SEC_EXP_ATTACH_OPT libbpfSecDefFlags = 1
	SEC_ATTACHABLE     libbpfSecDefFlags = 2
	SEC_ATTACHABLE_OPT libbpfSecDefFlags = SEC_ATTACHABLE | SEC_EXP_ATTACH_OPT
	SEC_ATTACH_BTF     libbpfSecDefFlags = 4
	SEC_SLEEPABLE      libbpfSecDefFlags = 8
	SEC_XDP_FRAGS      libbpfSecDefFlags = 16
	SEC_USDT           libbpfSecDefFlags = 32
)

// libbpfSecDef is one entry of libbpf's section table as SEC_DEF writes
// it: the name, the program type, the expected attach type and the flags.
type libbpfSecDef struct {
	sec        string
	progType   BpfProgType
	attachType BpfAttachType
	flags      libbpfSecDefFlags
}

// libbpfSectionDefs is section_defs from src/libbpf.c at libbpf commit
// 4f05fb027a08a8a66d03916cf6a68a91e2c720ea, entry for entry and in its
// order, with SEC_DEF's short program type spelled out and an attach type
// of 0 written BPF_ATTACH_TYPE_UNSPEC.
var libbpfSectionDefs = []libbpfSecDef{
	{"socket", BPF_PROG_TYPE_SOCKET_FILTER, BPF_ATTACH_TYPE_UNSPEC, SEC_NONE},
	{"sk_reuseport/migrate", BPF_PROG_TYPE_SK_REUSEPORT, BPF_SK_REUSEPORT_SELECT_OR_MIGRATE, SEC_ATTACHABLE},
	{"sk_reuseport", BPF_PROG_TYPE_SK_REUSEPORT, BPF_SK_REUSEPORT_SELECT, SEC_ATTACHABLE},
	{"kprobe+", BPF_PROG_TYPE_KPROBE, BPF_ATTACH_TYPE_UNSPEC, SEC_NONE},
	{"uprobe+", BPF_PROG_TYPE_KPROBE, BPF_ATTACH_TYPE_UNSPEC, SEC_NONE},
	{"uprobe.s+", BPF_PROG_TYPE_KPROBE, BPF_ATTACH_TYPE_UNSPEC, SEC_SLEEPABLE},
	{"kretprobe+", BPF_PROG_TYPE_KPROBE, BPF_ATTACH_TYPE_UNSPEC, SEC_NONE},
	{"uretprobe+", BPF_PROG_TYPE_KPROBE, BPF_ATTACH_TYPE_UNSPEC, SEC_NONE},
	{"uretprobe.s+", BPF_PROG_TYPE_KPROBE, BPF_ATTACH_TYPE_UNSPEC, SEC_SLEEPABLE},
	{"kprobe.multi+", BPF_PROG_TYPE_KPROBE, BPF_TRACE_KPROBE_MULTI, SEC_NONE},
	{"kretprobe.multi+", BPF_PROG_TYPE_KPROBE, BPF_TRACE_KPROBE_MULTI, SEC_NONE},
	{"kprobe.session+", BPF_PROG_TYPE_KPROBE, BPF_TRACE_KPROBE_SESSION, SEC_NONE},
	{"uprobe.multi+", BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_MULTI, SEC_NONE},
	{"uretprobe.multi+", BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_MULTI, SEC_NONE},
	{"uprobe.session+", BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_SESSION, SEC_NONE},
	{"uprobe.multi.s+", BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_MULTI, SEC_SLEEPABLE},
	{"uretprobe.multi.s+", BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_MULTI, SEC_SLEEPABLE},
	{"uprobe.session.s+", BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_SESSION, SEC_SLEEPABLE},
	{"ksyscall+", BPF_PROG_TYPE_KPROBE, BPF_ATTACH_TYPE_UNSPEC, SEC_NONE},
	{"kretsyscall+", BPF_PROG_TYPE_KPROBE, BPF_ATTACH_TYPE_UNSPEC, SEC_NONE},
	{"usdt+", BPF_PROG_TYPE_KPROBE, BPF_ATTACH_TYPE_UNSPEC, SEC_USDT},
	{"usdt.s+", BPF_PROG_TYPE_KPROBE, BPF_ATTACH_TYPE_UNSPEC, SEC_USDT | SEC_SLEEPABLE},
	{"tc/ingress", BPF_PROG_TYPE_SCHED_CLS, BPF_TCX_INGRESS, SEC_NONE},
	{"tc/egress", BPF_PROG_TYPE_SCHED_CLS, BPF_TCX_EGRESS, SEC_NONE},
	{"tcx/ingress", BPF_PROG_TYPE_SCHED_CLS, BPF_TCX_INGRESS, SEC_NONE},
	{"tcx/egress", BPF_PROG_TYPE_SCHED_CLS, BPF_TCX_EGRESS, SEC_NONE},
	{"tc", BPF_PROG_TYPE_SCHED_CLS, BPF_ATTACH_TYPE_UNSPEC, SEC_NONE},
	{"classifier", BPF_PROG_TYPE_SCHED_CLS, BPF_ATTACH_TYPE_UNSPEC, SEC_NONE},
	{"action", BPF_PROG_TYPE_SCHED_ACT, BPF_ATTACH_TYPE_UNSPEC, SEC_NONE},
	{"netkit/primary", BPF_PROG_TYPE_SCHED_CLS, BPF_NETKIT_PRIMARY, SEC_NONE},
	{"netkit/peer", BPF_PROG_TYPE_SCHED_CLS, BPF_NETKIT_PEER, SEC_NONE},
	{"tracepoint+", BPF_PROG_TYPE_TRACEPOINT, BPF_ATTACH_TYPE_UNSPEC, SEC_NONE},
	{"tp+", BPF_PROG_TYPE_TRACEPOINT, BPF_ATTACH_TYPE_UNSPEC, SEC_NONE},
	{"tracepoint.s+", BPF_PROG_TYPE_TRACEPOINT, BPF_ATTACH_TYPE_UNSPEC, SEC_SLEEPABLE},
	{"tp.s+", BPF_PROG_TYPE_TRACEPOINT, BPF_ATTACH_TYPE_UNSPEC, SEC_SLEEPABLE},
	{"raw_tracepoint+", BPF_PROG_TYPE_RAW_TRACEPOINT, BPF_ATTACH_TYPE_UNSPEC, SEC_NONE},
	{"raw_tp+", BPF_PROG_TYPE_RAW_TRACEPOINT, BPF_ATTACH_TYPE_UNSPEC, SEC_NONE},
	{"raw_tracepoint.s+", BPF_PROG_TYPE_RAW_TRACEPOINT, BPF_ATTACH_TYPE_UNSPEC, SEC_SLEEPABLE},
	{"raw_tp.s+", BPF_PROG_TYPE_RAW_TRACEPOINT, BPF_ATTACH_TYPE_UNSPEC, SEC_SLEEPABLE},
	{"raw_tracepoint.w+", BPF_PROG_TYPE_RAW_TRACEPOINT_WRITABLE, BPF_ATTACH_TYPE_UNSPEC, SEC_NONE},
	{"raw_tp.w+", BPF_PROG_TYPE_RAW_TRACEPOINT_WRITABLE, BPF_ATTACH_TYPE_UNSPEC, SEC_NONE},
	{"tp_btf+", BPF_PROG_TYPE_TRACING, BPF_TRACE_RAW_TP, SEC_ATTACH_BTF},
	{"tp_btf.s+", BPF_PROG_TYPE_TRACING, BPF_TRACE_RAW_TP, SEC_ATTACH_BTF | SEC_SLEEPABLE},
	{"fentry+", BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY, SEC_ATTACH_BTF},
	{"fmod_ret+", BPF_PROG_TYPE_TRACING, BPF_MODIFY_RETURN, SEC_ATTACH_BTF},
	{"fexit+", BPF_PROG_TYPE_TRACING, BPF_TRACE_FEXIT, SEC_ATTACH_BTF},
	{"fentry.s+", BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY, SEC_ATTACH_BTF | SEC_SLEEPABLE},
	{"fmod_ret.s+", BPF_PROG_TYPE_TRACING, BPF_MODIFY_RETURN, SEC_ATTACH_BTF | SEC_SLEEPABLE},
	{"fexit.s+", BPF_PROG_TYPE_TRACING, BPF_TRACE_FEXIT, SEC_ATTACH_BTF | SEC_SLEEPABLE},
	{"fsession+", BPF_PROG_TYPE_TRACING, BPF_TRACE_FSESSION, SEC_ATTACH_BTF},
	{"fsession.s+", BPF_PROG_TYPE_TRACING, BPF_TRACE_FSESSION, SEC_ATTACH_BTF | SEC_SLEEPABLE},
	{"fsession.multi+", BPF_PROG_TYPE_TRACING, BPF_TRACE_FSESSION_MULTI, SEC_NONE},
	{"fsession.multi.s+", BPF_PROG_TYPE_TRACING, BPF_TRACE_FSESSION_MULTI, SEC_SLEEPABLE},
	{"fentry.multi+", BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY_MULTI, SEC_NONE},
	{"fexit.multi+", BPF_PROG_TYPE_TRACING, BPF_TRACE_FEXIT_MULTI, SEC_NONE},
	{"fentry.multi.s+", BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY_MULTI, SEC_SLEEPABLE},
	{"fexit.multi.s+", BPF_PROG_TYPE_TRACING, BPF_TRACE_FEXIT_MULTI, SEC_SLEEPABLE},
	{"freplace+", BPF_PROG_TYPE_EXT, BPF_ATTACH_TYPE_UNSPEC, SEC_ATTACH_BTF},
	{"lsm+", BPF_PROG_TYPE_LSM, BPF_LSM_MAC, SEC_ATTACH_BTF},
	{"lsm.s+", BPF_PROG_TYPE_LSM, BPF_LSM_MAC, SEC_ATTACH_BTF | SEC_SLEEPABLE},
	{"lsm_cgroup+", BPF_PROG_TYPE_LSM, BPF_LSM_CGROUP, SEC_ATTACH_BTF},
	{"iter+", BPF_PROG_TYPE_TRACING, BPF_TRACE_ITER, SEC_ATTACH_BTF},
	{"iter.s+", BPF_PROG_TYPE_TRACING, BPF_TRACE_ITER, SEC_ATTACH_BTF | SEC_SLEEPABLE},
	{"syscall", BPF_PROG_TYPE_SYSCALL, BPF_ATTACH_TYPE_UNSPEC, SEC_SLEEPABLE},
	{"xdp.frags/devmap", BPF_PROG_TYPE_XDP, BPF_XDP_DEVMAP, SEC_XDP_FRAGS},
	{"xdp/devmap", BPF_PROG_TYPE_XDP, BPF_XDP_DEVMAP, SEC_ATTACHABLE},
	{"xdp.frags/cpumap", BPF_PROG_TYPE_XDP, BPF_XDP_CPUMAP, SEC_XDP_FRAGS},
	{"xdp/cpumap", BPF_PROG_TYPE_XDP, BPF_XDP_CPUMAP, SEC_ATTACHABLE},
	{"xdp.frags", BPF_PROG_TYPE_XDP, BPF_XDP, SEC_XDP_FRAGS},
	{"xdp", BPF_PROG_TYPE_XDP, BPF_XDP, SEC_ATTACHABLE_OPT},
	{"perf_event", BPF_PROG_TYPE_PERF_EVENT, BPF_ATTACH_TYPE_UNSPEC, SEC_NONE},
	{"lwt_in", BPF_PROG_TYPE_LWT_IN, BPF_ATTACH_TYPE_UNSPEC, SEC_NONE},
	{"lwt_out", BPF_PROG_TYPE_LWT_OUT, BPF_ATTACH_TYPE_UNSPEC, SEC_NONE},
	{"lwt_xmit", BPF_PROG_TYPE_LWT_XMIT, BPF_ATTACH_TYPE_UNSPEC, SEC_NONE},
	{"lwt_seg6local", BPF_PROG_TYPE_LWT_SEG6LOCAL, BPF_ATTACH_TYPE_UNSPEC, SEC_NONE},
	{"sockops", BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS, SEC_ATTACHABLE_OPT},
	{"sk_skb/stream_parser", BPF_PROG_TYPE_SK_SKB, BPF_SK_SKB_STREAM_PARSER, SEC_ATTACHABLE_OPT},
	{"sk_skb/stream_verdict", BPF_PROG_TYPE_SK_SKB, BPF_SK_SKB_STREAM_VERDICT, SEC_ATTACHABLE_OPT},
	{"sk_skb/verdict", BPF_PROG_TYPE_SK_SKB, BPF_SK_SKB_VERDICT, SEC_ATTACHABLE_OPT},
	{"sk_skb", BPF_PROG_TYPE_SK_SKB, BPF_ATTACH_TYPE_UNSPEC, SEC_NONE},
	{"sk_msg", BPF_PROG_TYPE_SK_MSG, BPF_SK_MSG_VERDICT, SEC_ATTACHABLE_OPT},
	{"lirc_mode2", BPF_PROG_TYPE_LIRC_MODE2, BPF_LIRC_MODE2, SEC_ATTACHABLE_OPT},
	{"flow_dissector", BPF_PROG_TYPE_FLOW_DISSECTOR, BPF_FLOW_DISSECTOR, SEC_ATTACHABLE_OPT},
	{"cgroup_skb/ingress", BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_INGRESS, SEC_ATTACHABLE_OPT},
	{"cgroup_skb/egress", BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_EGRESS, SEC_ATTACHABLE_OPT},
	{"cgroup/skb", BPF_PROG_TYPE_CGROUP_SKB, BPF_ATTACH_TYPE_UNSPEC, SEC_NONE},
	{"cgroup/sock_create", BPF_PROG_TYPE_CGROUP_SOCK, BPF_CGROUP_INET_SOCK_CREATE, SEC_ATTACHABLE},
	{"cgroup/sock_release", BPF_PROG_TYPE_CGROUP_SOCK, BPF_CGROUP_INET_SOCK_RELEASE, SEC_ATTACHABLE},
	{"cgroup/sock", BPF_PROG_TYPE_CGROUP_SOCK, BPF_CGROUP_INET_SOCK_CREATE, SEC_ATTACHABLE_OPT},
	{"cgroup/post_bind4", BPF_PROG_TYPE_CGROUP_SOCK, BPF_CGROUP_INET4_POST_BIND, SEC_ATTACHABLE},
	{"cgroup/post_bind6", BPF_PROG_TYPE_CGROUP_SOCK, BPF_CGROUP_INET6_POST_BIND, SEC_ATTACHABLE},
	{"cgroup/bind4", BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_INET4_BIND, SEC_ATTACHABLE},
	{"cgroup/bind6", BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_INET6_BIND, SEC_ATTACHABLE},
	{"cgroup/connect4", BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_INET4_CONNECT, SEC_ATTACHABLE},
	{"cgroup/connect6", BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_INET6_CONNECT, SEC_ATTACHABLE},
	{"cgroup/connect_unix", BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_UNIX_CONNECT, SEC_ATTACHABLE},
	{"cgroup/sendmsg4", BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_UDP4_SENDMSG, SEC_ATTACHABLE},
	{"cgroup/sendmsg6", BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_UDP6_SENDMSG, SEC_ATTACHABLE},
	{"cgroup/sendmsg_unix", BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_UNIX_SENDMSG, SEC_ATTACHABLE},
	{"cgroup/recvmsg4", BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_UDP4_RECVMSG, SEC_ATTACHABLE},
	{"cgroup/recvmsg6", BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_UDP6_RECVMSG, SEC_ATTACHABLE},
	{"cgroup/recvmsg_unix", BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_UNIX_RECVMSG, SEC_ATTACHABLE},
	{"cgroup/getpeername4", BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_INET4_GETPEERNAME, SEC_ATTACHABLE},
	{"cgroup/getpeername6", BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_INET6_GETPEERNAME, SEC_ATTACHABLE},
	{"cgroup/getpeername_unix", BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_UNIX_GETPEERNAME, SEC_ATTACHABLE},
	{"cgroup/getsockname4", BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_INET4_GETSOCKNAME, SEC_ATTACHABLE},
	{"cgroup/getsockname6", BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_INET6_GETSOCKNAME, SEC_ATTACHABLE},
	{"cgroup/getsockname_unix", BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_UNIX_GETSOCKNAME, SEC_ATTACHABLE},
	{"cgroup/sysctl", BPF_PROG_TYPE_CGROUP_SYSCTL, BPF_CGROUP_SYSCTL, SEC_ATTACHABLE},
	{"cgroup/getsockopt", BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_GETSOCKOPT, SEC_ATTACHABLE},
	{"cgroup/setsockopt", BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_SETSOCKOPT, SEC_ATTACHABLE},
	{"cgroup/dev", BPF_PROG_TYPE_CGROUP_DEVICE, BPF_CGROUP_DEVICE, SEC_ATTACHABLE_OPT},
	{"struct_ops+", BPF_PROG_TYPE_STRUCT_OPS, BPF_ATTACH_TYPE_UNSPEC, SEC_NONE},
	{"struct_ops.s+", BPF_PROG_TYPE_STRUCT_OPS, BPF_ATTACH_TYPE_UNSPEC, SEC_SLEEPABLE},
	{"sk_lookup", BPF_PROG_TYPE_SK_LOOKUP, BPF_SK_LOOKUP, SEC_ATTACHABLE},
	{"netfilter", BPF_PROG_TYPE_NETFILTER, BPF_NETFILTER, SEC_NONE},
}

// portSecDef returns the entry the port's table must have for e: libbpf's
// SEC_SLEEPABLE and SEC_XDP_FRAGS become the BPF_F_SLEEPABLE and
// BPF_F_XDP_HAS_FRAGS program flags, SEC_ATTACH_BTF becomes secAttachProg
// for an EXT program, which attaches to a function of another program, and
// secAttachBTF for the others, SEC_USDT becomes secUSDT and SEC_ATTACHABLE,
// alone or in SEC_ATTACHABLE_OPT, becomes secAttachable. SEC_EXP_ATTACH_OPT
// has no counterpart.
func (e libbpfSecDef) portSecDef() secDef {
	d := secDef{sec: e.sec, progType: e.progType, attachType: e.attachType}
	if e.flags&SEC_SLEEPABLE != 0 {
		d.progFlags |= BPF_F_SLEEPABLE
	}
	if e.flags&SEC_XDP_FRAGS != 0 {
		d.progFlags |= BPF_F_XDP_HAS_FRAGS
	}
	if e.flags&SEC_ATTACH_BTF != 0 {
		if e.progType == BPF_PROG_TYPE_EXT {
			d.flags |= secAttachProg
		} else {
			d.flags |= secAttachBTF
		}
	}
	if e.flags&SEC_USDT != 0 {
		d.flags |= secUSDT
	}
	if e.flags&SEC_ATTACHABLE != 0 {
		d.flags |= secAttachable
	}
	return d
}

// TestSecDefsMatchLibbpf checks that the port's table is libbpf's, entry
// for entry: the same names in the same order, with each entry's program
// type, expected attach type and flags. A dropped, added, reordered or
// changed entry fails.
func TestSecDefsMatchLibbpf(t *testing.T) {
	const known = SEC_ATTACHABLE_OPT | SEC_ATTACH_BTF | SEC_SLEEPABLE | SEC_XDP_FRAGS | SEC_USDT
	for i, e := range libbpfSectionDefs {
		if e.flags&^known != 0 {
			t.Errorf("libbpf entry %q has unknown flags %#x", e.sec, e.flags&^known)
		}
		if i >= len(secDefs) {
			t.Errorf("entry %d: port table ends, libbpf has %q", i, e.sec)
			continue
		}
		if got, want := secDefs[i], e.portSecDef(); got != want {
			t.Errorf("entry %d = %+v, want %+v", i, got, want)
		}
	}
	for _, d := range secDefs[min(len(secDefs), len(libbpfSectionDefs)):] {
		t.Errorf("port entry %q is not in libbpf's table", d.sec)
	}
}

// secFixture is the sec scenario fixture: what libbpf's section table and
// the section prefix give each program of an object at open, or the errno
// of an open libbpf refuses.
type secFixture struct {
	Object    string `json:"object"`
	OpenErrno int32  `json:"open_errno"`
	Programs  []struct {
		Name                string `json:"name"`
		Section             string `json:"section"`
		Type                uint32 `json:"type"`
		ExpectedAttachType  uint32 `json:"expected_attach_type"`
		Sleepable           bool   `json:"sleepable"`
		Flags               uint32 `json:"flags"`
		Autoload            bool   `json:"autoload"`
		LoadStrategy        uint32 `json:"load_strategy"`
		UnloadedAttachErrno int32  `json:"unloaded_attach_errno"`
	} `json:"programs"`
	Names []secNameLookup `json:"names"`
}

// secNameLookup is what libbpf_prog_type_by_name and
// libbpf_attach_type_by_name return for a section name: the errno of each,
// 0 on success, and the types each gave, 0 when it failed.
type secNameLookup struct {
	Name               string `json:"name"`
	ProgTypeErrno      int32  `json:"prog_type_errno"`
	ProgType           uint32 `json:"prog_type"`
	ExpectedAttachType uint32 `json:"expected_attach_type"`
	AttachTypeErrno    int32  `json:"attach_type_errno"`
	AttachType         uint32 `json:"attach_type"`
}

func loadSecFixture(t *testing.T) secFixture {
	t.Helper()
	return loadSecFixtureFile(t, "sec.json")
}

// loadSecFixtureFile reads the sec scenario fixture name from
// testdata/oracle.
func loadSecFixtureFile(t *testing.T, name string) secFixture {
	t.Helper()

	data, err := os.ReadFile("../testdata/oracle/" + name)
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	var f secFixture
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatalf("parse fixture: %v", err)
	}
	return f
}

// TestOpenSecDefObject opens sec_def.bpf.o and compares every program's
// section, type, expected attach type, sleepable flag, program flags,
// autoload and load strategy with libbpf's, and the errno of the automatic
// attach of the unloaded program: EOPNOTSUPP for a section without a
// definition or whose definition has no automatic attach, checked before
// the descriptor, and EINVAL for the others. The object has a program for
// every entry of the table, targeted '+' sections, '+' and exact names with
// more after them, which have no definition and stay BPF_PROG_TYPE_UNSPEC,
// and sections that start with '?' or '!', whose prefix the open strips.
func TestOpenSecDefObject(t *testing.T) {
	f := loadSecFixture(t)
	obj := openProg(t, f.Object)

	prog := BpfObjectNextProgram(obj, nil)
	for i, want := range f.Programs {
		if prog == nil {
			t.Fatalf("object has %d programs, fixture %d", i, len(f.Programs))
		}
		if BpfProgramName(prog) != want.Name || BpfProgramSectionName(prog) != want.Section {
			t.Fatalf("program %d is %s in %q, want %s in %q", i, prog.name, prog.sectionName, want.Name, want.Section)
		}
		flags := BpfProgramFlags(prog)
		sleepable := flags&BPF_F_SLEEPABLE != 0
		if uint32(BpfProgramTypeOf(prog)) != want.Type || uint32(BpfProgramExpectedAttachType(prog)) != want.ExpectedAttachType ||
			sleepable != want.Sleepable || flags != want.Flags {
			t.Errorf("%s in %q: type %d attach %d sleepable %v flags %#x, want %d, %d, %v, %#x", want.Name, want.Section,
				prog.progType, prog.expectedAttachType, sleepable, flags,
				want.Type, want.ExpectedAttachType, want.Sleepable, want.Flags)
		}
		if BpfProgramAutoload(prog) != want.Autoload || uint32(BpfProgramLoadStrategy(prog)) != want.LoadStrategy {
			t.Errorf("%s in %q: autoload %v strategy %d, want %v, %d", want.Name, want.Section,
				BpfProgramAutoload(prog), BpfProgramLoadStrategy(prog), want.Autoload, want.LoadStrategy)
		}
		if got := unloadedAttachErrno(prog); got != want.UnloadedAttachErrno {
			t.Errorf("%s in %q: unloaded attach errno %d, want %d", want.Name, want.Section, got, want.UnloadedAttachErrno)
		}
		prog = BpfObjectNextProgram(obj, prog)
	}
	if prog != nil {
		t.Fatalf("extra program %s in %q", prog.name, prog.sectionName)
	}
}

// unloadedAttachErrno returns the errno of BpfProgramAttach on the
// unloaded prog, 0 for a link, which it destroys.
func unloadedAttachErrno(prog *BpfProgram) int32 {
	link, err := BpfProgramAttach(prog)
	if link != nil {
		BpfLinkDestroy(link)
	}
	return errno32(err)
}

// TestSecDefFixtureCoversTable checks that every entry of the table is the
// definition of at least one program of sec_def.bpf.o, so the sec oracle
// compares every entry with libbpf.
func TestSecDefFixtureCoversTable(t *testing.T) {
	covered := make(map[string]bool)
	for _, p := range loadSecFixture(t).Programs {
		if d, ok := findSecDef(p.Section); ok {
			covered[d.sec] = true
		}
	}
	for _, d := range secDefs {
		if !covered[d.sec] {
			t.Errorf("no program of sec_def.bpf.o is in a %q section", d.sec)
		}
	}
}

// bareSectionAttach is how BpfProgramAttach treats a section: op is the
// operation of the error, and an errno of 0 means a kernel error from the
// attach function op names, for a program with a descriptor no process has.
type bareSectionAttach struct {
	section string
	op      string
	errno   unix.Errno
}

// bareSectionAttaches lists the bare form of every '+' entry and every
// exact entry. The trace, LSM and iterator attaches take their target from
// the load, so their bare sections attach; the others name nothing and
// return EOPNOTSUPP, as do the exact sections, lsm_cgroup and struct_ops,
// which have no automatic attach. The bare usdt.s section is EINVAL: only
// "usdt" is taken as bare, and libbpf's usdt parser refuses a name that does
// not start with "usdt/".
var bareSectionAttaches = func() []bareSectionAttach {
	var cases []bareSectionAttach
	add := func(op string, errno unix.Errno, sections ...string) {
		for _, s := range sections {
			cases = append(cases, bareSectionAttach{s, op, errno})
		}
	}
	add("bpf_program__attach", unix.EOPNOTSUPP,
		"socket", "sk_reuseport/migrate", "sk_reuseport",
		"kprobe", "uprobe", "uprobe.s", "kretprobe", "uretprobe", "uretprobe.s",
		"kprobe.multi", "kretprobe.multi", "kprobe.session",
		"uprobe.multi", "uretprobe.multi", "uprobe.session",
		"uprobe.multi.s", "uretprobe.multi.s", "uprobe.session.s",
		"ksyscall", "kretsyscall", "usdt",
		"tracepoint", "tp", "tracepoint.s", "tp.s",
		"raw_tracepoint", "raw_tp", "raw_tracepoint.s", "raw_tp.s", "raw_tracepoint.w", "raw_tp.w",
		"fsession.multi", "fsession.multi.s", "fentry.multi", "fexit.multi", "fentry.multi.s", "fexit.multi.s",
		"tc/ingress", "tc/egress", "tcx/ingress", "tcx/egress", "tc", "classifier", "action",
		"netkit/primary", "netkit/peer", "lsm_cgroup", "syscall",
		"xdp.frags/devmap", "xdp/devmap", "xdp.frags/cpumap", "xdp/cpumap", "xdp.frags", "xdp",
		"perf_event", "lwt_in", "lwt_out", "lwt_xmit", "lwt_seg6local", "sockops",
		"sk_skb/stream_parser", "sk_skb/stream_verdict", "sk_skb/verdict", "sk_skb",
		"sk_msg", "lirc_mode2", "flow_dissector",
		"cgroup_skb/ingress", "cgroup_skb/egress", "cgroup/skb",
		"cgroup/sock_create", "cgroup/sock_release", "cgroup/sock", "cgroup/post_bind4", "cgroup/post_bind6",
		"cgroup/bind4", "cgroup/bind6", "cgroup/connect4", "cgroup/connect6", "cgroup/connect_unix",
		"cgroup/sendmsg4", "cgroup/sendmsg6", "cgroup/sendmsg_unix",
		"cgroup/recvmsg4", "cgroup/recvmsg6", "cgroup/recvmsg_unix",
		"cgroup/getpeername4", "cgroup/getpeername6", "cgroup/getpeername_unix",
		"cgroup/getsockname4", "cgroup/getsockname6", "cgroup/getsockname_unix",
		"cgroup/sysctl", "cgroup/getsockopt", "cgroup/setsockopt", "cgroup/dev",
		"struct_ops", "struct_ops.s", "sk_lookup", "netfilter")
	add("bpf_program__attach", unix.EINVAL, "usdt.s")
	add("bpf_program__attach_trace", 0,
		"tp_btf", "tp_btf.s", "fentry", "fmod_ret", "fexit", "fentry.s", "fmod_ret.s", "fexit.s",
		"fsession", "fsession.s", "freplace")
	add("bpf_program__attach_lsm", 0, "lsm", "lsm.s")
	add("bpf_program__attach_iter", 0, "iter", "iter.s")
	return cases
}()

// TestBpfProgramAttachBareSections checks the automatic attach of every
// bare section and that the list covers every entry of the table.
func TestBpfProgramAttachBareSections(t *testing.T) {
	listed := make(map[string]bool)
	for _, tt := range bareSectionAttaches {
		listed[tt.section] = true
		t.Run(tt.section, func(t *testing.T) {
			checkSectionAttach(t, tt)
		})
	}
	for _, d := range secDefs {
		if section := secDefSections(d)[0]; !listed[section] {
			t.Errorf("bare section %q of %q has no expected attach", section, d.sec)
		}
	}
}

// TestBpfProgramAttachSectionsWithoutAttach checks that a section without a
// definition, such as a tracing multi name with another suffix, and an
// lsm_cgroup or struct_ops section with a target return EOPNOTSUPP.
func TestBpfProgramAttachSectionsWithoutAttach(t *testing.T) {
	for _, section := range []string{
		"ksyscallx", "kprobe.multix", "lsm_cgroupx", "tc/other", "xdp/other", "xdp.frags/other",
		"netfilterx", "cgroup/sock_other", "sk_skb/other", "fentry.multix/f", "fexit.multi.x/f",
		"lsm_cgroup/socket_bind", "struct_ops/init", "struct_ops.s/init",
	} {
		t.Run(section, func(t *testing.T) {
			checkSectionAttach(t, bareSectionAttach{section, "bpf_program__attach", unix.EOPNOTSUPP})
		})
	}
}

// checkSectionAttach attaches a program in tt.section with a descriptor no
// process has open and checks the error against tt.
func checkSectionAttach(t *testing.T, tt bareSectionAttach) {
	t.Helper()

	prog := fakeLoadedProgram()
	setSection(prog, tt.section)
	link, err := BpfProgramAttach(prog)
	if tt.errno != 0 {
		checkAttachError(t, link, err, tt.op, tt.errno)
		return
	}
	if link != nil {
		BpfLinkDestroy(link)
		t.Fatal("attach returned a link")
	}
	var e *Error
	if !errors.As(err, &e) || e.Op != tt.op || e.Errno == unix.EOPNOTSUPP {
		t.Fatalf("attach error = %#v, want op %s and a kernel error", err, tt.op)
	}
}

// TestLoadProgramUnspec checks that a program whose section has no
// definition fails its load with EINVAL and libbpf's message before
// anything reaches the kernel.
func TestLoadProgramUnspec(t *testing.T) {
	obj := openProg(t, "sec_def.bpf.o")
	prog := BpfObjectFindProgramByName(obj, "sec_ksyscallx")
	if prog == nil {
		t.Fatal("program sec_ksyscallx not found")
	}

	err := loadProgram(obj, &progCode{prog: prog, insns: prog.insns}, []byte("GPL\x00"))
	var e *Error
	if !errors.As(err, &e) || e.Op != "bpf_object__load" || e.Errno != unix.EINVAL {
		t.Fatalf("load error = %#v, want bpf_object__load and EINVAL", err)
	}
	if want := "prog 'sec_ksyscallx': missing BPF prog type, check ELF section name 'ksyscallx'"; e.Log != want {
		t.Errorf("log = %q, want %q", e.Log, want)
	}
	if prog.fd != -1 {
		t.Errorf("program descriptor = %d, want -1", prog.fd)
	}
}

// TestLoadProgramStructOps checks that a struct_ops program, which no
// .struct_ops map gave an attach BTF id, fails its load with EINVAL and
// libbpf's message before anything reaches the kernel.
func TestLoadProgramStructOps(t *testing.T) {
	obj := openProg(t, "sec_def.bpf.o")
	for _, name := range []string{"sec_struct_ops", "sec_struct_ops_s_target"} {
		prog := BpfObjectFindProgramByName(obj, name)
		if prog == nil {
			t.Fatalf("program %s not found", name)
		}

		err := loadProgram(obj, &progCode{prog: prog, insns: prog.insns}, []byte("GPL\x00"))
		var e *Error
		if !errors.As(err, &e) || e.Op != "bpf_object__load" || e.Errno != unix.EINVAL {
			t.Fatalf("%s: load error = %#v, want bpf_object__load and EINVAL", name, err)
		}
		want := "prog '" + name + "': SEC(\"struct_ops\") program isn't referenced anywhere, did you forget to use it?"
		if e.Log != want {
			t.Errorf("%s: log = %q, want %q", name, e.Log, want)
		}
		if prog.fd != -1 {
			t.Errorf("%s: program descriptor = %d, want -1", name, prog.fd)
		}
	}
}

// checkTypeByName compares LibbpfProgTypeByName and LibbpfAttachTypeByName
// of want.Name with want: the types, and for a failure the op and errno.
func checkTypeByName(t *testing.T, want secNameLookup) {
	t.Helper()

	progType, expAttach, err := LibbpfProgTypeByName(want.Name)
	if errno32(err) != want.ProgTypeErrno || uint32(progType) != want.ProgType || uint32(expAttach) != want.ExpectedAttachType {
		t.Errorf("LibbpfProgTypeByName(%q) = %d, %d, %v; want %d, %d, errno %d", want.Name,
			progType, expAttach, err, want.ProgType, want.ExpectedAttachType, want.ProgTypeErrno)
	} else if err != nil {
		checkProgramError(t, err, "libbpf_prog_type_by_name", unix.Errno(want.ProgTypeErrno))
	}

	attach, err := LibbpfAttachTypeByName(want.Name)
	if errno32(err) != want.AttachTypeErrno || uint32(attach) != want.AttachType {
		t.Errorf("LibbpfAttachTypeByName(%q) = %d, %v; want %d, errno %d", want.Name,
			attach, err, want.AttachType, want.AttachTypeErrno)
	} else if err != nil {
		checkProgramError(t, err, "libbpf_attach_type_by_name", unix.Errno(want.AttachTypeErrno))
	}
}

// TestTypeByNameOracle replays the names list of the sec fixture, libbpf's
// two section name lookups on the section of every program of
// sec_def.bpf.o, in program order, and on the empty name and "!sockops".
// The sections cover every table entry, targeted '+' sections, names no
// entry matches and names that keep a '?' or '!' prefix.
func TestTypeByNameOracle(t *testing.T) {
	f := loadSecFixture(t)
	extra := []string{"", "!sockops"}
	if len(f.Names) != len(f.Programs)+len(extra) {
		t.Fatalf("fixture has %d names, want one per program, %d, and %d more", len(f.Names), len(f.Programs), len(extra))
	}
	for i, want := range f.Names {
		section := ""
		if i < len(f.Programs) {
			section = f.Programs[i].Section
		} else {
			section = extra[i-len(f.Programs)]
		}
		if want.Name != section {
			t.Fatalf("name %d is %q, want %q", i, want.Name, section)
		}
		checkTypeByName(t, want)
	}
}

// TestTypeByNameTable runs every entry of libbpf's section table, as
// libbpfSectionDefs transcribes it, through both lookups: its name, and for
// a '+' entry the bare name and the name with a target. Each gives the
// entry's program and expected attach types, and the attach type lookup
// gives the expected attach type of an entry libbpf marks SEC_ATTACHABLE,
// alone or in SEC_ATTACHABLE_OPT, and EINVAL for the others.
func TestTypeByNameTable(t *testing.T) {
	attachable := 0
	for _, e := range libbpfSectionDefs {
		for _, section := range secDefSections(e.portSecDef()) {
			want := secNameLookup{Name: section, ProgType: uint32(e.progType), ExpectedAttachType: uint32(e.attachType)}
			if e.flags&SEC_ATTACHABLE != 0 {
				want.AttachType = uint32(e.attachType)
			} else {
				want.AttachTypeErrno = int32(unix.EINVAL)
			}
			checkTypeByName(t, want)
		}
		if e.flags&SEC_ATTACHABLE != 0 {
			attachable++
		}
	}
	if attachable != 41 {
		t.Errorf("libbpf's table has %d attachable entries, want 41", attachable)
	}
}

// TestTypeByNameHandlers checks the custom handlers in both lookups. A
// section handler, with or without callbacks, gives the program type
// lookup the types it was registered with, before the table, so one that
// takes cgroup/dev from the table changes what the name gives; the attach
// type lookup refuses every name a handler matches with EINVAL, even with
// the types of an attachable entry. The fallback handler matches only what
// neither a section handler nor the table does, the empty name included.
// Unregistered, the names are unknown again.
func TestTypeByNameHandlers(t *testing.T) {
	einval := int32(unix.EINVAL)
	t.Run("section", func(t *testing.T) {
		called := func(what string) { t.Errorf("lookup ran the %s callback", what) }
		registerHandler(t, new("gobpfgo_byname+"), BPF_PROG_TYPE_KPROBE, BPF_TRACE_KPROBE_MULTI, nil)
		registerHandler(t, new("gobpfgo_byname_cb"), BPF_PROG_TYPE_XDP, BPF_XDP, &LibbpfProgHandlerOpts{
			Cookie:      1,
			ProgSetupFn: func(*BpfProgram, int64) error { called("setup"); return nil },
			ProgPrepareLoadFn: func(*BpfProgram, *BpfProgLoadOpts, int64) error {
				called("prepare load")
				return nil
			},
			ProgAttachFn: func(*BpfProgram, int64) (*BpfLink, error) { called("attach"); return nil, nil },
		})
		registerHandler(t, new("cgroup/dev"), BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS, nil)

		kprobe, xdp := uint32(BPF_PROG_TYPE_KPROBE), uint32(BPF_PROG_TYPE_XDP)
		sockOps := uint32(BPF_PROG_TYPE_SOCK_OPS)
		for _, want := range []secNameLookup{
			{Name: "gobpfgo_byname", ProgType: kprobe, ExpectedAttachType: uint32(BPF_TRACE_KPROBE_MULTI), AttachTypeErrno: einval},
			{Name: "gobpfgo_byname/x", ProgType: kprobe, ExpectedAttachType: uint32(BPF_TRACE_KPROBE_MULTI), AttachTypeErrno: einval},
			{Name: "gobpfgo_byname_cb", ProgType: xdp, ExpectedAttachType: uint32(BPF_XDP), AttachTypeErrno: einval},
			{Name: "cgroup/dev", ProgType: sockOps, ExpectedAttachType: uint32(BPF_CGROUP_SOCK_OPS), AttachTypeErrno: einval},
			{Name: "sockops", ProgType: sockOps, ExpectedAttachType: uint32(BPF_CGROUP_SOCK_OPS), AttachType: uint32(BPF_CGROUP_SOCK_OPS)},
			{Name: "gobpfgo_bynamex", ProgTypeErrno: int32(unix.ESRCH), AttachTypeErrno: einval},
		} {
			checkTypeByName(t, want)
		}
	})
	t.Run("fallback", func(t *testing.T) {
		registerHandler(t, nil, BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS, nil)

		sockOps := uint32(BPF_PROG_TYPE_SOCK_OPS)
		for _, want := range []secNameLookup{
			{Name: "gobpfgo_byname", ProgType: sockOps, ExpectedAttachType: uint32(BPF_CGROUP_SOCK_OPS), AttachTypeErrno: einval},
			{Name: "", ProgType: sockOps, ExpectedAttachType: uint32(BPF_CGROUP_SOCK_OPS), AttachTypeErrno: einval},
			{Name: "sockops", ProgType: sockOps, ExpectedAttachType: uint32(BPF_CGROUP_SOCK_OPS), AttachType: uint32(BPF_CGROUP_SOCK_OPS)},
			{Name: "xdp", ProgType: uint32(BPF_PROG_TYPE_XDP), ExpectedAttachType: uint32(BPF_XDP), AttachType: uint32(BPF_XDP)},
		} {
			checkTypeByName(t, want)
		}
	})
	for _, name := range []string{"gobpfgo_byname", "gobpfgo_byname_cb", ""} {
		checkTypeByName(t, secNameLookup{Name: name, ProgTypeErrno: int32(unix.ESRCH), AttachTypeErrno: einval})
	}
	checkTypeByName(t, secNameLookup{Name: "cgroup/dev", ProgType: uint32(BPF_PROG_TYPE_CGROUP_DEVICE),
		ExpectedAttachType: uint32(BPF_CGROUP_DEVICE), AttachType: uint32(BPF_CGROUP_DEVICE)})
}

// TestTypeByNameUnknown checks the refusals of a name nothing matches, an
// unknown one and the empty one, with no handler registered: ESRCH and
// EINVAL with zero types and libbpf's messages, which name the section.
func TestTypeByNameUnknown(t *testing.T) {
	for _, name := range []string{"gobpfgo_unknown", ""} {
		progType, expAttach, err := LibbpfProgTypeByName(name)
		if progType != 0 || expAttach != 0 {
			t.Errorf("LibbpfProgTypeByName(%q) types = %d, %d, want 0, 0", name, progType, expAttach)
		}
		checkProgramError(t, err, "libbpf_prog_type_by_name", unix.ESRCH)
		if want := "failed to guess program type from ELF section '" + name + "'"; !errors.Is(err, unix.ESRCH) || err.(*Error).Log != want {
			t.Errorf("LibbpfProgTypeByName(%q) = %v, want log %q", name, err, want)
		}

		attach, err := LibbpfAttachTypeByName(name)
		if attach != 0 {
			t.Errorf("LibbpfAttachTypeByName(%q) = %d, want 0", name, attach)
		}
		checkProgramError(t, err, "libbpf_attach_type_by_name", unix.EINVAL)
		if want := "failed to guess attach type based on ELF section name '" + name + "'"; !errors.Is(err, unix.EINVAL) || err.(*Error).Log != want {
			t.Errorf("LibbpfAttachTypeByName(%q) = %v, want log %q", name, err, want)
		}
	}

	_, err := LibbpfAttachTypeByName("kprobe")
	checkProgramError(t, err, "libbpf_attach_type_by_name", unix.EINVAL)
	if e, ok := err.(*Error); !ok || e.Log != "" {
		t.Errorf("LibbpfAttachTypeByName(kprobe) = %#v, want EINVAL without a message", err)
	}
}
