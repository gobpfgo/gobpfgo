// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: bpf_program_attach_fd, bpf_program__attach_cgroup, bpf_program__attach_cgroup_opts, bpf_program__attach_netns, bpf_program__attach_sockmap, bpf_program__attach_xdp, bpf_program__attach_tcx, bpf_program__attach_netkit, bpf_program__attach_netfilter, bpf_program__attach_freplace, struct bpf_tcx_opts, struct bpf_netkit_opts, struct bpf_netfilter_opts, BPF_F_NETFILTER_IP_DEFRAG

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"fmt"

	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// BpfCgroupOpts are the optional settings of BpfProgramAttachCgroupOpts.
//
// RelativeFD or RelativeID names the program or link the new program is
// placed next to; at most one of them may be set. Flags carries the link
// attach flags, such as BPF_F_BEFORE, BPF_F_AFTER and BPF_F_LINK; the attach
// adds BPF_F_ID itself when RelativeID is set. ExpectedRevision, when
// nonzero, makes the kernel refuse the attach with ESTALE if the cgroup's
// program list for the attach type changed since that revision.
type BpfCgroupOpts struct {
	Flags            uint32
	RelativeFD       int
	RelativeID       uint32
	ExpectedRevision uint64
}

// BpfProgramAttachCgroup attaches a loaded program to the cgroup v2 directory
// cgroupFD through a BPF link, with the program's expected attach type, such
// as BPF_CGROUP_INET_INGRESS for a cgroup_skb/ingress program. The caller
// keeps cgroupFD and owns the returned link, which BpfLinkDestroy detaches.
// See bpfProgramAttachFD for the errors.
func BpfProgramAttachCgroup(prog *BpfProgram, cgroupFD int) (*BpfLink, error) {
	return bpfProgramAttachFD(prog, cgroupFD, "bpf_program__attach_cgroup", nil)
}

// BpfProgramAttachCgroupOpts attaches a loaded program to the cgroup v2
// directory cgroupFD like BpfProgramAttachCgroup, with the placement, flags
// and expected revision in opts, which may be nil. It returns EINVAL when
// both RelativeFD and RelativeID are set. The kernel refuses relative
// placement and nonzero flags with EINVAL when it predates multi-program
// cgroup attachment, and ignores ExpectedRevision there.
func BpfProgramAttachCgroupOpts(prog *BpfProgram, cgroupFD int, opts *BpfCgroupOpts) (*BpfLink, error) {
	const op = "bpf_program__attach_cgroup_opts"

	attr, err := cgroupOptsAttr(opts)
	if err != nil {
		return nil, attachErr(op, err)
	}
	return bpfProgramAttachFD(prog, cgroupFD, op, attr)
}

// cgroupOptsAttr returns the link flags and cgroup fields of opts, or nil for
// nil opts. It returns EINVAL when both RelativeFD and RelativeID are set.
func cgroupOptsAttr(opts *BpfCgroupOpts) (*sys.LinkCreateAttr, error) {
	if opts == nil {
		return nil, nil
	}
	if opts.RelativeFD != 0 && opts.RelativeID != 0 {
		return nil, unix.EINVAL
	}
	return &sys.LinkCreateAttr{
		Flags:                  opts.Flags,
		CgroupRelativeFD:       uint32(opts.RelativeFD),
		CgroupRelativeID:       opts.RelativeID,
		CgroupExpectedRevision: opts.ExpectedRevision,
	}, nil
}

// BpfProgramAttachNetns attaches a loaded program, such as a flow_dissector
// program, to the network namespace netnsFD, an open /proc/<pid>/ns/net,
// through a BPF link with the program's expected attach type. The caller
// keeps netnsFD and owns the returned link. See bpfProgramAttachFD for the
// errors.
func BpfProgramAttachNetns(prog *BpfProgram, netnsFD int) (*BpfLink, error) {
	return bpfProgramAttachFD(prog, netnsFD, "bpf_program__attach_netns", nil)
}

// BpfProgramAttachXDP attaches a loaded XDP program to the network interface
// with index ifindex through a BPF link with the program's expected attach
// type, BPF_XDP for an xdp section. The kernel picks the attach mode. It
// returns EEXIST or EBUSY from the kernel when the interface already has an
// XDP program. See bpfProgramAttachFD for the other errors.
func BpfProgramAttachXDP(prog *BpfProgram, ifindex int) (*BpfLink, error) {
	return bpfProgramAttachFD(prog, ifindex, "bpf_program__attach_xdp", nil)
}

// BpfTcxOpts are the optional settings of BpfProgramAttachTcx.
//
// RelativeFD or RelativeID names the program or link the new program is
// placed next to in the interface's tcx chain; at most one of them may be
// set. Flags carries the link attach flags, such as BPF_F_BEFORE,
// BPF_F_AFTER and BPF_F_LINK; the attach adds BPF_F_ID itself when
// RelativeID is set. ExpectedRevision, when nonzero, makes the kernel refuse
// the attach with ESTALE if the chain changed since that revision.
type BpfTcxOpts struct {
	Flags            uint32
	RelativeFD       uint32
	RelativeID       uint32
	ExpectedRevision uint64
}

// BpfProgramAttachTcx attaches a loaded program to the tcx hook of the
// network interface with index ifindex through a BPF link with the
// program's expected attach type: BPF_TCX_INGRESS for a tcx/ingress program
// and BPF_TCX_EGRESS for a tcx/egress one. opts, which may be nil, carries
// the placement, flags and expected revision. The caller owns the returned
// link, which BpfLinkDestroy detaches.
//
// It returns EINVAL for a nil, unloaded or closed program, an ifindex of 0
// and options with both RelativeFD and RelativeID set, before any system
// call. A program loaded for another section keeps its own attach type, so
// the link is that section's, an XDP link for an xdp program, or the kernel
// refuses it with its errno, ENXIO for a netkit program on an interface that
// is not a netkit device; nonzero placement options on a program whose
// attach type is not a tcx one fail with EINVAL before the call (see
// bpfProgramAttachFD). Kernels before tcx links (Linux 6.6) refuse the
// attach with their errno.
func BpfProgramAttachTcx(prog *BpfProgram, ifindex int, opts *BpfTcxOpts) (*BpfLink, error) {
	const op = "bpf_program__attach_tcx"

	attr := tcxOptsAttr(opts)
	if err := checkNetdevAttach(prog, ifindex, attr.TcxRelativeFD, attr.TcxRelativeID, op); err != nil {
		return nil, err
	}
	return bpfProgramAttachFD(prog, ifindex, op, attr)
}

// tcxOptsAttr returns the link flags and tcx fields of opts, all zero for nil
// opts.
func tcxOptsAttr(opts *BpfTcxOpts) *sys.LinkCreateAttr {
	if opts == nil {
		return &sys.LinkCreateAttr{}
	}
	return &sys.LinkCreateAttr{
		Flags:               opts.Flags,
		TcxRelativeFD:       opts.RelativeFD,
		TcxRelativeID:       opts.RelativeID,
		TcxExpectedRevision: opts.ExpectedRevision,
	}
}

// BpfNetkitOpts are the optional settings of BpfProgramAttachNetkit, with
// the meaning BpfTcxOpts gives them for the device's netkit chain.
type BpfNetkitOpts struct {
	Flags            uint32
	RelativeFD       uint32
	RelativeID       uint32
	ExpectedRevision uint64
}

// BpfProgramAttachNetkit attaches a loaded program to the netkit device
// with index ifindex, the primary device of a netkit pair, through a BPF
// link with the program's expected attach type: BPF_NETKIT_PRIMARY for a
// netkit/primary program, which runs on the primary device, and
// BPF_NETKIT_PEER for a netkit/peer one, which the kernel attaches to the
// primary's peer. opts, which may be nil, carries the placement, flags and
// expected revision as for BpfProgramAttachTcx. The caller owns the returned
// link.
//
// It returns EINVAL for a nil, unloaded or closed program, an ifindex of 0
// and options with both RelativeFD and RelativeID set, before any system
// call. The kernel refuses an interface that is not a netkit primary device
// with ENXIO and, before netkit (Linux 6.7), the attach type with its errno.
// A program loaded for another section keeps its own attach type, as for
// BpfProgramAttachTcx, so a tcx program gets a tcx link on the interface.
func BpfProgramAttachNetkit(prog *BpfProgram, ifindex int, opts *BpfNetkitOpts) (*BpfLink, error) {
	const op = "bpf_program__attach_netkit"

	attr := netkitOptsAttr(opts)
	if err := checkNetdevAttach(prog, ifindex, attr.NetkitRelativeFD, attr.NetkitRelativeID, op); err != nil {
		return nil, err
	}
	return bpfProgramAttachFD(prog, ifindex, op, attr)
}

// netkitOptsAttr returns the link flags and netkit fields of opts, all zero
// for nil opts.
func netkitOptsAttr(opts *BpfNetkitOpts) *sys.LinkCreateAttr {
	if opts == nil {
		return &sys.LinkCreateAttr{}
	}
	return &sys.LinkCreateAttr{
		Flags:                  opts.Flags,
		NetkitRelativeFD:       opts.RelativeFD,
		NetkitRelativeID:       opts.RelativeID,
		NetkitExpectedRevision: opts.ExpectedRevision,
	}
}

// checkNetdevAttach applies the option checks the tcx and netkit attaches
// make before bpfProgramAttachFD checks that the program is loaded: a nil
// program, an ifindex of 0 and both relative fields set are EINVAL.
func checkNetdevAttach(prog *BpfProgram, ifindex int, relativeFD, relativeID uint32, op string) error {
	if prog == nil {
		return &Error{Op: op, Errno: unix.EINVAL}
	}
	if ifindex == 0 {
		return &Error{Op: op, Errno: unix.EINVAL,
			Log: fmt.Sprintf("prog '%s': target netdevice ifindex cannot be zero", prog.name)}
	}
	if relativeFD != 0 && relativeID != 0 {
		return &Error{Op: op, Errno: unix.EINVAL,
			Log: fmt.Sprintf("prog '%s': relative_fd and relative_id cannot be set at the same time", prog.name)}
	}
	return nil
}

// BPF_F_NETFILTER_IP_DEFRAG makes a netfilter link enable IP defragmentation
// for its hook, so the program sees reassembled packets. The kernel then
// requires a priority after the defragmentation hook.
const BPF_F_NETFILTER_IP_DEFRAG uint32 = 1 << 0

// BpfNetfilterOpts are the settings of BpfProgramAttachNetfilter: the
// protocol family Pf, unix.NFPROTO_IPV4 or unix.NFPROTO_IPV6, the hook
// number Hooknum, such as unix.NF_INET_LOCAL_OUT, the hook Priority and the
// netfilter link Flags, 0 or BPF_F_NETFILTER_IP_DEFRAG.
type BpfNetfilterOpts struct {
	Pf       uint32
	Hooknum  uint32
	Priority int32
	Flags    uint32
}

// BpfProgramAttachNetfilter attaches a loaded netfilter program to the
// netfilter hook opts names, in the caller's network namespace, through a
// BPF link with attach type BPF_NETFILTER. A nil opts means every field 0.
// The caller owns the returned link, which BpfLinkDestroy detaches.
//
// It returns EINVAL for a nil, unloaded or closed program before any system
// call. The kernel checks the options and returns its errno: EAFNOSUPPORT
// for a protocol family other than IPv4 and IPv6, which is what a nil opts
// gets, EPROTO for a hook number out of range, EOPNOTSUPP for unknown flags
// and ERANGE for a reserved priority. A program of another type and, before
// netfilter links (Linux 6.4), the attach type are refused with the
// kernel's errno too.
func BpfProgramAttachNetfilter(prog *BpfProgram, opts *BpfNetfilterOpts) (*BpfLink, error) {
	const op = "bpf_program__attach_netfilter"

	if err := checkAttachProgram(prog, op); err != nil {
		return nil, err
	}
	fd, err := sys.LinkCreate(netfilterLinkAttr(prog, opts), nil)
	if err != nil {
		return nil, attachErr(op, err)
	}
	return &BpfLink{fd: fd, perfFD: -1}, nil
}

// netfilterLinkAttr returns the link attribute of a netfilter attach: the
// loaded prog's descriptor, no target, attach type BPF_NETFILTER whatever
// the program's expected attach type, and the fields of opts, all zero for
// nil opts.
func netfilterLinkAttr(prog *BpfProgram, opts *BpfNetfilterOpts) *sys.LinkCreateAttr {
	attr := &sys.LinkCreateAttr{ProgFD: uint32(prog.fd), AttachType: uint32(BPF_NETFILTER)}
	if opts != nil {
		attr.NetfilterPf = opts.Pf
		attr.NetfilterHooknum = opts.Hooknum
		attr.NetfilterPriority = opts.Priority
		attr.NetfilterFlags = opts.Flags
	}
	return attr
}

// BpfProgramAttachSockmap attaches a loaded program, such as an sk_msg
// program, to the sockmap or sockhash mapFD through a BPF link with the
// program's expected attach type. The caller keeps mapFD and owns the
// returned link. Sockmap links need Linux 6.10 or newer; older kernels
// return EINVAL. See bpfProgramAttachFD for the other errors.
func BpfProgramAttachSockmap(prog *BpfProgram, mapFD int) (*BpfLink, error) {
	return bpfProgramAttachFD(prog, mapFD, "bpf_program__attach_sockmap", nil)
}

// BpfProgramAttachFreplace attaches a loaded freplace program, of type
// BPF_PROG_TYPE_EXT, in place of the function attachFuncName of the loaded
// program targetFD. The BPF link carries the target descriptor, the
// function's BTF id in the target's BTF and the program's attach type, 0
// for a freplace program. The target need not be the program the freplace
// program was loaded against, but the kernel requires a function of the
// same type. With targetFD 0 and an empty attachFuncName it attaches to the
// function the program was loaded against, like BpfProgramAttachTrace,
// which the kernel allows only for the first attach. The caller keeps
// targetFD and owns the returned link. The kernel loads a freplace program
// only against a target, which BpfProgramSetAttachTarget sets before
// BpfObjectLoad.
//
// It returns EINVAL for a nil program, when exactly one of targetFD and
// attachFuncName is set, when the program type is not BPF_PROG_TYPE_EXT
// and for an unloaded program, before any system call; libbpf reads the
// target BTF before it checks that the program is loaded. A target lookup
// that fails returns the error findProgBTFID reports: EINVAL for a target
// without BTF, as libbpf does, ENOENT for a function its BTF lacks and the
// kernel errno for a bad descriptor, EBADFD for one that is not open. A
// link the kernel refuses returns its errno.
func BpfProgramAttachFreplace(prog *BpfProgram, targetFD int, attachFuncName string) (*BpfLink, error) {
	const op = "bpf_program__attach_freplace"

	if prog == nil {
		return nil, &Error{Op: op, Errno: unix.EINVAL}
	}
	if (targetFD != 0) != (attachFuncName != "") {
		return nil, &Error{Op: op, Errno: unix.EINVAL,
			Log: fmt.Sprintf("prog '%s': supply none or both of target_fd and attach_func_name", prog.name)}
	}
	if prog.progType != BPF_PROG_TYPE_EXT {
		return nil, &Error{Op: op, Errno: unix.EINVAL,
			Log: fmt.Sprintf("prog '%s': only BPF_PROG_TYPE_EXT can attach as freplace", prog.name)}
	}
	if err := checkAttachProgram(prog, op); err != nil {
		return nil, err
	}

	if targetFD == 0 {
		// No target: attach to the load-time target, through the
		// raw tracepoint open command on kernels without tracing
		// links, as libbpf does.
		link, err := BpfProgramAttachTrace(prog)
		if err != nil {
			return nil, &Error{Op: op, Errno: errnoFromError(err)}
		}
		return link, nil
	}

	btfID, err := findProgBTFID(attachFuncName, targetFD, prog.obj.token())
	if err != nil {
		return nil, &Error{Op: op, Errno: errnoFromError(err), Log: err.Error()}
	}
	return bpfProgramAttachFD(prog, targetFD, op, &sys.LinkCreateAttr{TargetBTFID: btfID})
}

// bpfProgramAttachFD creates a BPF link from the loaded prog to targetFD, a
// descriptor or, for XDP, tcx and netkit, an interface index, with the
// program's expected attach type. attr, which may be nil, carries the flags
// and union fields of the link; the call fills in the program, target and
// attach type. The attach type selects the union member the attr fields
// belong to, and the link attribute validation refuses nonzero fields of
// another member with EINVAL, where libbpf's bpf_link_create refuses some
// and reads the others' bytes as the selected member of its C union. It
// returns EINVAL for a nil or unloaded program, and the kernel errno when
// the link is refused.
func bpfProgramAttachFD(prog *BpfProgram, targetFD int, op string, attr *sys.LinkCreateAttr) (*BpfLink, error) {
	if err := checkAttachProgram(prog, op); err != nil {
		return nil, err
	}

	fd, err := sys.LinkCreate(attachFDAttr(prog, targetFD, attr), nil)
	if err != nil {
		return nil, attachErr(op, err)
	}
	return &BpfLink{fd: fd, perfFD: -1}, nil
}

// attachFDAttr returns a copy of attr, or a zero attribute when attr is nil,
// with the loaded prog's descriptor, targetFD and the program's expected
// attach type.
func attachFDAttr(prog *BpfProgram, targetFD int, attr *sys.LinkCreateAttr) *sys.LinkCreateAttr {
	out := &sys.LinkCreateAttr{}
	if attr != nil {
		*out = *attr
	}
	out.ProgFD = uint32(prog.fd)
	out.TargetFD = uint32(targetFD)
	out.AttachType = uint32(prog.expectedAttachType)
	return out
}
