// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: section_defs, sec_def_matches, find_sec_def

package libbpf

import "strings"

// secFlags are the loader flags of a section definition.
type secFlags uint32

const (
	// secAttachBTF marks sections whose target is a function name in the
	// kernel BTF; the program's attach target is the text after the first
	// '/'. The bare forms name none, so BpfProgramSetAttachTarget must.
	secAttachBTF secFlags = 1 << iota
	// secUSDT marks USDT sections. Their programs are loaded with the
	// uprobe multi expected attach type when the kernel has that link, so
	// BpfProgramAttachUsdt can attach every call site through one link.
	secUSDT
	// secAttachProg marks sections whose target is a function of another
	// BPF program, freplace. The program's attach target is the text after
	// the first '/'; the load looks it up in the BTF of the program
	// BpfProgramSetAttachTarget names, never in the kernel BTF. The bare
	// freplace section names no function, so BpfProgramSetAttachTarget
	// must. libbpf marks freplace SEC_ATTACH_BTF and tells it apart by
	// program type.
	secAttachProg
	// secAttachable is libbpf's SEC_ATTACHABLE, which SEC_ATTACHABLE_OPT
	// includes: the legacy mark of the sections whose programs attached
	// through BPF_PROG_ATTACH. It has no effect on an open, a load or an
	// attach; only LibbpfAttachTypeByName reads it.
	secAttachable
)

// secDef is one entry of the section-definition table. sec is libbpf's name
// for the entry, with its matching rule in the last byte; see matches.
type secDef struct {
	sec        string
	progType   BpfProgType
	attachType BpfAttachType
	progFlags  uint32
	flags      secFlags
}

// secDefs is libbpf's section table, every entry in libbpf's order, because
// the first entry that matches a section wins. libbpf's SEC_SLEEPABLE and
// SEC_XDP_FRAGS are the BPF_F_SLEEPABLE and BPF_F_XDP_HAS_FRAGS program
// flags. SEC_ATTACHABLE, alone or in SEC_ATTACHABLE_OPT, is secAttachable,
// which only LibbpfAttachTypeByName reads. SEC_EXP_ATTACH_OPT, which drops
// the expected attach type on a kernel older than the 5.10 floor, is not
// kept: the type is always sent.
var secDefs = []secDef{
	{"socket", BPF_PROG_TYPE_SOCKET_FILTER, BPF_ATTACH_TYPE_UNSPEC, 0, 0},
	{"sk_reuseport/migrate", BPF_PROG_TYPE_SK_REUSEPORT, BPF_SK_REUSEPORT_SELECT_OR_MIGRATE, 0, secAttachable},
	{"sk_reuseport", BPF_PROG_TYPE_SK_REUSEPORT, BPF_SK_REUSEPORT_SELECT, 0, secAttachable},
	{"kprobe+", BPF_PROG_TYPE_KPROBE, BPF_ATTACH_TYPE_UNSPEC, 0, 0},
	{"uprobe+", BPF_PROG_TYPE_KPROBE, BPF_ATTACH_TYPE_UNSPEC, 0, 0},
	{"uprobe.s+", BPF_PROG_TYPE_KPROBE, BPF_ATTACH_TYPE_UNSPEC, BPF_F_SLEEPABLE, 0},
	{"kretprobe+", BPF_PROG_TYPE_KPROBE, BPF_ATTACH_TYPE_UNSPEC, 0, 0},
	{"uretprobe+", BPF_PROG_TYPE_KPROBE, BPF_ATTACH_TYPE_UNSPEC, 0, 0},
	{"uretprobe.s+", BPF_PROG_TYPE_KPROBE, BPF_ATTACH_TYPE_UNSPEC, BPF_F_SLEEPABLE, 0},
	{"kprobe.multi+", BPF_PROG_TYPE_KPROBE, BPF_TRACE_KPROBE_MULTI, 0, 0},
	{"kretprobe.multi+", BPF_PROG_TYPE_KPROBE, BPF_TRACE_KPROBE_MULTI, 0, 0},
	{"kprobe.session+", BPF_PROG_TYPE_KPROBE, BPF_TRACE_KPROBE_SESSION, 0, 0},
	{"uprobe.multi+", BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_MULTI, 0, 0},
	{"uretprobe.multi+", BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_MULTI, 0, 0},
	{"uprobe.session+", BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_SESSION, 0, 0},
	{"uprobe.multi.s+", BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_MULTI, BPF_F_SLEEPABLE, 0},
	{"uretprobe.multi.s+", BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_MULTI, BPF_F_SLEEPABLE, 0},
	{"uprobe.session.s+", BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_SESSION, BPF_F_SLEEPABLE, 0},
	{"ksyscall+", BPF_PROG_TYPE_KPROBE, BPF_ATTACH_TYPE_UNSPEC, 0, 0},
	{"kretsyscall+", BPF_PROG_TYPE_KPROBE, BPF_ATTACH_TYPE_UNSPEC, 0, 0},
	{"usdt+", BPF_PROG_TYPE_KPROBE, BPF_ATTACH_TYPE_UNSPEC, 0, secUSDT},
	{"usdt.s+", BPF_PROG_TYPE_KPROBE, BPF_ATTACH_TYPE_UNSPEC, BPF_F_SLEEPABLE, secUSDT},
	{"tc/ingress", BPF_PROG_TYPE_SCHED_CLS, BPF_TCX_INGRESS, 0, 0},
	{"tc/egress", BPF_PROG_TYPE_SCHED_CLS, BPF_TCX_EGRESS, 0, 0},
	{"tcx/ingress", BPF_PROG_TYPE_SCHED_CLS, BPF_TCX_INGRESS, 0, 0},
	{"tcx/egress", BPF_PROG_TYPE_SCHED_CLS, BPF_TCX_EGRESS, 0, 0},
	{"tc", BPF_PROG_TYPE_SCHED_CLS, BPF_ATTACH_TYPE_UNSPEC, 0, 0},
	{"classifier", BPF_PROG_TYPE_SCHED_CLS, BPF_ATTACH_TYPE_UNSPEC, 0, 0},
	{"action", BPF_PROG_TYPE_SCHED_ACT, BPF_ATTACH_TYPE_UNSPEC, 0, 0},
	{"netkit/primary", BPF_PROG_TYPE_SCHED_CLS, BPF_NETKIT_PRIMARY, 0, 0},
	{"netkit/peer", BPF_PROG_TYPE_SCHED_CLS, BPF_NETKIT_PEER, 0, 0},
	{"tracepoint+", BPF_PROG_TYPE_TRACEPOINT, BPF_ATTACH_TYPE_UNSPEC, 0, 0},
	{"tp+", BPF_PROG_TYPE_TRACEPOINT, BPF_ATTACH_TYPE_UNSPEC, 0, 0},
	{"tracepoint.s+", BPF_PROG_TYPE_TRACEPOINT, BPF_ATTACH_TYPE_UNSPEC, BPF_F_SLEEPABLE, 0},
	{"tp.s+", BPF_PROG_TYPE_TRACEPOINT, BPF_ATTACH_TYPE_UNSPEC, BPF_F_SLEEPABLE, 0},
	{"raw_tracepoint+", BPF_PROG_TYPE_RAW_TRACEPOINT, BPF_ATTACH_TYPE_UNSPEC, 0, 0},
	{"raw_tp+", BPF_PROG_TYPE_RAW_TRACEPOINT, BPF_ATTACH_TYPE_UNSPEC, 0, 0},
	{"raw_tracepoint.s+", BPF_PROG_TYPE_RAW_TRACEPOINT, BPF_ATTACH_TYPE_UNSPEC, BPF_F_SLEEPABLE, 0},
	{"raw_tp.s+", BPF_PROG_TYPE_RAW_TRACEPOINT, BPF_ATTACH_TYPE_UNSPEC, BPF_F_SLEEPABLE, 0},
	{"raw_tracepoint.w+", BPF_PROG_TYPE_RAW_TRACEPOINT_WRITABLE, BPF_ATTACH_TYPE_UNSPEC, 0, 0},
	{"raw_tp.w+", BPF_PROG_TYPE_RAW_TRACEPOINT_WRITABLE, BPF_ATTACH_TYPE_UNSPEC, 0, 0},
	{"tp_btf+", BPF_PROG_TYPE_TRACING, BPF_TRACE_RAW_TP, 0, secAttachBTF},
	{"tp_btf.s+", BPF_PROG_TYPE_TRACING, BPF_TRACE_RAW_TP, BPF_F_SLEEPABLE, secAttachBTF},
	{"fentry+", BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY, 0, secAttachBTF},
	{"fmod_ret+", BPF_PROG_TYPE_TRACING, BPF_MODIFY_RETURN, 0, secAttachBTF},
	{"fexit+", BPF_PROG_TYPE_TRACING, BPF_TRACE_FEXIT, 0, secAttachBTF},
	{"fentry.s+", BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY, BPF_F_SLEEPABLE, secAttachBTF},
	{"fmod_ret.s+", BPF_PROG_TYPE_TRACING, BPF_MODIFY_RETURN, BPF_F_SLEEPABLE, secAttachBTF},
	{"fexit.s+", BPF_PROG_TYPE_TRACING, BPF_TRACE_FEXIT, BPF_F_SLEEPABLE, secAttachBTF},
	{"fsession+", BPF_PROG_TYPE_TRACING, BPF_TRACE_FSESSION, 0, secAttachBTF},
	{"fsession.s+", BPF_PROG_TYPE_TRACING, BPF_TRACE_FSESSION, BPF_F_SLEEPABLE, secAttachBTF},
	{"fsession.multi+", BPF_PROG_TYPE_TRACING, BPF_TRACE_FSESSION_MULTI, 0, 0},
	{"fsession.multi.s+", BPF_PROG_TYPE_TRACING, BPF_TRACE_FSESSION_MULTI, BPF_F_SLEEPABLE, 0},
	{"fentry.multi+", BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY_MULTI, 0, 0},
	{"fexit.multi+", BPF_PROG_TYPE_TRACING, BPF_TRACE_FEXIT_MULTI, 0, 0},
	{"fentry.multi.s+", BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY_MULTI, BPF_F_SLEEPABLE, 0},
	{"fexit.multi.s+", BPF_PROG_TYPE_TRACING, BPF_TRACE_FEXIT_MULTI, BPF_F_SLEEPABLE, 0},
	{"freplace+", BPF_PROG_TYPE_EXT, BPF_ATTACH_TYPE_UNSPEC, 0, secAttachProg},
	{"lsm+", BPF_PROG_TYPE_LSM, BPF_LSM_MAC, 0, secAttachBTF},
	{"lsm.s+", BPF_PROG_TYPE_LSM, BPF_LSM_MAC, BPF_F_SLEEPABLE, secAttachBTF},
	{"lsm_cgroup+", BPF_PROG_TYPE_LSM, BPF_LSM_CGROUP, 0, secAttachBTF},
	{"iter+", BPF_PROG_TYPE_TRACING, BPF_TRACE_ITER, 0, secAttachBTF},
	{"iter.s+", BPF_PROG_TYPE_TRACING, BPF_TRACE_ITER, BPF_F_SLEEPABLE, secAttachBTF},
	{"syscall", BPF_PROG_TYPE_SYSCALL, BPF_ATTACH_TYPE_UNSPEC, BPF_F_SLEEPABLE, 0},
	{"xdp.frags/devmap", BPF_PROG_TYPE_XDP, BPF_XDP_DEVMAP, BPF_F_XDP_HAS_FRAGS, 0},
	{"xdp/devmap", BPF_PROG_TYPE_XDP, BPF_XDP_DEVMAP, 0, secAttachable},
	{"xdp.frags/cpumap", BPF_PROG_TYPE_XDP, BPF_XDP_CPUMAP, BPF_F_XDP_HAS_FRAGS, 0},
	{"xdp/cpumap", BPF_PROG_TYPE_XDP, BPF_XDP_CPUMAP, 0, secAttachable},
	{"xdp.frags", BPF_PROG_TYPE_XDP, BPF_XDP, BPF_F_XDP_HAS_FRAGS, 0},
	{"xdp", BPF_PROG_TYPE_XDP, BPF_XDP, 0, secAttachable},
	{"perf_event", BPF_PROG_TYPE_PERF_EVENT, BPF_ATTACH_TYPE_UNSPEC, 0, 0},
	{"lwt_in", BPF_PROG_TYPE_LWT_IN, BPF_ATTACH_TYPE_UNSPEC, 0, 0},
	{"lwt_out", BPF_PROG_TYPE_LWT_OUT, BPF_ATTACH_TYPE_UNSPEC, 0, 0},
	{"lwt_xmit", BPF_PROG_TYPE_LWT_XMIT, BPF_ATTACH_TYPE_UNSPEC, 0, 0},
	{"lwt_seg6local", BPF_PROG_TYPE_LWT_SEG6LOCAL, BPF_ATTACH_TYPE_UNSPEC, 0, 0},
	{"sockops", BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS, 0, secAttachable},
	{"sk_skb/stream_parser", BPF_PROG_TYPE_SK_SKB, BPF_SK_SKB_STREAM_PARSER, 0, secAttachable},
	{"sk_skb/stream_verdict", BPF_PROG_TYPE_SK_SKB, BPF_SK_SKB_STREAM_VERDICT, 0, secAttachable},
	{"sk_skb/verdict", BPF_PROG_TYPE_SK_SKB, BPF_SK_SKB_VERDICT, 0, secAttachable},
	{"sk_skb", BPF_PROG_TYPE_SK_SKB, BPF_ATTACH_TYPE_UNSPEC, 0, 0},
	{"sk_msg", BPF_PROG_TYPE_SK_MSG, BPF_SK_MSG_VERDICT, 0, secAttachable},
	{"lirc_mode2", BPF_PROG_TYPE_LIRC_MODE2, BPF_LIRC_MODE2, 0, secAttachable},
	{"flow_dissector", BPF_PROG_TYPE_FLOW_DISSECTOR, BPF_FLOW_DISSECTOR, 0, secAttachable},
	{"cgroup_skb/ingress", BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_INGRESS, 0, secAttachable},
	{"cgroup_skb/egress", BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_EGRESS, 0, secAttachable},
	{"cgroup/skb", BPF_PROG_TYPE_CGROUP_SKB, BPF_ATTACH_TYPE_UNSPEC, 0, 0},
	{"cgroup/sock_create", BPF_PROG_TYPE_CGROUP_SOCK, BPF_CGROUP_INET_SOCK_CREATE, 0, secAttachable},
	{"cgroup/sock_release", BPF_PROG_TYPE_CGROUP_SOCK, BPF_CGROUP_INET_SOCK_RELEASE, 0, secAttachable},
	{"cgroup/sock", BPF_PROG_TYPE_CGROUP_SOCK, BPF_CGROUP_INET_SOCK_CREATE, 0, secAttachable},
	{"cgroup/post_bind4", BPF_PROG_TYPE_CGROUP_SOCK, BPF_CGROUP_INET4_POST_BIND, 0, secAttachable},
	{"cgroup/post_bind6", BPF_PROG_TYPE_CGROUP_SOCK, BPF_CGROUP_INET6_POST_BIND, 0, secAttachable},
	{"cgroup/bind4", BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_INET4_BIND, 0, secAttachable},
	{"cgroup/bind6", BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_INET6_BIND, 0, secAttachable},
	{"cgroup/connect4", BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_INET4_CONNECT, 0, secAttachable},
	{"cgroup/connect6", BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_INET6_CONNECT, 0, secAttachable},
	{"cgroup/connect_unix", BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_UNIX_CONNECT, 0, secAttachable},
	{"cgroup/sendmsg4", BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_UDP4_SENDMSG, 0, secAttachable},
	{"cgroup/sendmsg6", BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_UDP6_SENDMSG, 0, secAttachable},
	{"cgroup/sendmsg_unix", BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_UNIX_SENDMSG, 0, secAttachable},
	{"cgroup/recvmsg4", BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_UDP4_RECVMSG, 0, secAttachable},
	{"cgroup/recvmsg6", BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_UDP6_RECVMSG, 0, secAttachable},
	{"cgroup/recvmsg_unix", BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_UNIX_RECVMSG, 0, secAttachable},
	{"cgroup/getpeername4", BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_INET4_GETPEERNAME, 0, secAttachable},
	{"cgroup/getpeername6", BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_INET6_GETPEERNAME, 0, secAttachable},
	{"cgroup/getpeername_unix", BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_UNIX_GETPEERNAME, 0, secAttachable},
	{"cgroup/getsockname4", BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_INET4_GETSOCKNAME, 0, secAttachable},
	{"cgroup/getsockname6", BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_INET6_GETSOCKNAME, 0, secAttachable},
	{"cgroup/getsockname_unix", BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_UNIX_GETSOCKNAME, 0, secAttachable},
	{"cgroup/sysctl", BPF_PROG_TYPE_CGROUP_SYSCTL, BPF_CGROUP_SYSCTL, 0, secAttachable},
	{"cgroup/getsockopt", BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_GETSOCKOPT, 0, secAttachable},
	{"cgroup/setsockopt", BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_SETSOCKOPT, 0, secAttachable},
	{"cgroup/dev", BPF_PROG_TYPE_CGROUP_DEVICE, BPF_CGROUP_DEVICE, 0, secAttachable},
	{"struct_ops+", BPF_PROG_TYPE_STRUCT_OPS, BPF_ATTACH_TYPE_UNSPEC, 0, 0},
	{"struct_ops.s+", BPF_PROG_TYPE_STRUCT_OPS, BPF_ATTACH_TYPE_UNSPEC, BPF_F_SLEEPABLE, 0},
	{"sk_lookup", BPF_PROG_TYPE_SK_LOOKUP, BPF_SK_LOOKUP, 0, secAttachable},
	{"netfilter", BPF_PROG_TYPE_NETFILTER, BPF_NETFILTER, 0, 0},
}

// matches reports whether section matches d, as secMatches describes.
func (d secDef) matches(section string) bool {
	return secMatches(d.sec, section)
}

// secMatches reports whether section matches the definition name sec. A
// name that ends in '/' matches any section it is a prefix of. A name that
// ends in '+' matches the name without the '+' exactly, or followed by '/'
// and anything, so "kprobe+" matches "kprobe" and "kprobe/f" but not
// "kprobe.multi". Any other name matches only itself, so an empty name
// matches only an empty section; libbpf reads the byte before an empty
// name for its rule, which the table never has.
func secMatches(sec, section string) bool {
	switch {
	case strings.HasSuffix(sec, "/"):
		return strings.HasPrefix(section, sec)
	case strings.HasSuffix(sec, "+"):
		rest, ok := strings.CutPrefix(section, strings.TrimSuffix(sec, "+"))
		return ok && (rest == "" || rest[0] == '/')
	default:
		return section == sec
	}
}

// target returns the text of section, a section d matches, after d's name:
// everything after a '/' name, everything after the '/' that follows a '+'
// name, and nothing for an exact name. bare reports a '+' section without
// the '/', such as "kprobe", which names no target.
func (d secDef) target(section string) (target string, bare bool) {
	switch {
	case strings.HasSuffix(d.sec, "/"):
		return section[len(d.sec):], false
	case strings.HasSuffix(d.sec, "+"):
		rest := section[len(d.sec)-1:]
		if rest == "" {
			return "", true
		}
		return rest[1:], false
	default:
		return "", false
	}
}

// findSecDef returns the first definition in secDefs that matches section,
// and false when none does. It does not look at the custom handlers;
// findProgSecDef does.
func findSecDef(section string) (secDef, bool) {
	for _, d := range secDefs {
		if d.matches(section) {
			return d, true
		}
	}
	return secDef{}, false
}
