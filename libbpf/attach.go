// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: bpf_program__attach_tracepoint_opts, bpf_program__attach_perf_event_opts, bpf_program__attach_raw_tracepoint_opts, bpf_program__attach_kprobe_multi_opts, bpf_program__attach_uprobe_multi, bpf_program__attach_trace_opts, bpf_program__attach_lsm, bpf_program__attach, attach_uprobe_multi, attach_ksyscall

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"debug/elf"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// BPF_F_KPROBE_MULTI_RETURN makes a kprobe multi link call the program when
// the probed functions return.
const BPF_F_KPROBE_MULTI_RETURN uint32 = 1

// BpfTracepointOpts are the optional settings of
// BpfProgramAttachTracepointOpts.
type BpfTracepointOpts struct {
	BpfCookie uint64
}

// BpfPerfEventOpts are the optional settings of
// BpfProgramAttachPerfEventOpts.
type BpfPerfEventOpts struct {
	BpfCookie        uint64
	ForceIoctlAttach bool
	DontEnable       bool
}

// BpfRawTracepointOpts are the optional settings of
// BpfProgramAttachRawTracepointOpts.
type BpfRawTracepointOpts struct {
	Cookie uint64
}

// BpfKprobeMultiOpts are the settings of BpfProgramAttachKprobeMulti. Exactly
// one of Pattern, Symbols and Addrs selects the functions. Pattern is a
// function name in which '*' matches any run of characters and '?' any one
// character; Symbols are function names and Addrs function addresses, used
// as given. Cookies, when present, has one entry per symbol or address and
// cannot be combined with Pattern. Retprobe calls the program when the
// functions return; Session calls it on entry and, unless the entry run
// returns nonzero, on return. Retprobe and Session are mutually exclusive.
// UniqueMatch requires Pattern to match exactly one traceable function, even
// a Pattern without wildcards, which is then looked up in the function list
// instead of being passed to the kernel by name.
type BpfKprobeMultiOpts struct {
	Pattern     string
	Symbols     []string
	Addrs       []uint64
	Cookies     []uint64
	Retprobe    bool
	Session     bool
	UniqueMatch bool
}

// BpfUprobeMultiOpts are the optional settings of
// BpfProgramAttachUprobeMulti. Exactly one of Syms and Offsets selects the
// probe locations, and its length is the probe count. Syms are function names
// resolved to file offsets in the binary; Offsets are file offsets used as
// given. RefCtrOffsets and Cookies are optional and, when set, have one entry
// per probe. Retprobe and Session are mutually exclusive.
type BpfUprobeMultiOpts struct {
	Syms          []string
	Offsets       []uint64
	RefCtrOffsets []uint64
	Cookies       []uint64
	Retprobe      bool
	Session       bool
}

// BpfTraceOpts are the optional settings of BpfProgramAttachTraceOpts.
type BpfTraceOpts struct {
	BpfCookie uint64
}

// BpfProgramAttachTracepoint attaches a loaded program to a tracepoint named
// category/name, such as syscalls/sys_enter_openat.
func BpfProgramAttachTracepoint(prog *BpfProgram, category, name string) (*BpfLink, error) {
	return BpfProgramAttachTracepointOpts(prog, category, name, nil)
}

// BpfProgramAttachTracepointOpts attaches a loaded program to a tracepoint
// with the given options. BpfCookie requires a kernel with BPF perf link
// support and returns EOPNOTSUPP on the ioctl fallback.
func BpfProgramAttachTracepointOpts(prog *BpfProgram, category, name string, opts *BpfTracepointOpts) (*BpfLink, error) {
	const op = "bpf_program__attach_tracepoint"
	if err := checkAttachProgram(prog, op); err != nil {
		return nil, err
	}
	if category == "" || name == "" {
		return nil, attachErr(op, unix.EINVAL)
	}
	if opts == nil {
		opts = &BpfTracepointOpts{}
	}

	id, err := tracepointID(category, name)
	if err != nil {
		return nil, attachErr(op, errnoFromError(err))
	}
	perfFD, err := openTracepointPerf(id, -1, 0)
	if err != nil {
		return nil, attachErr(op, errnoFromError(err))
	}

	perfOpts := &BpfPerfEventOpts{BpfCookie: opts.BpfCookie}
	link, err := BpfProgramAttachPerfEventOpts(prog, perfFD, perfOpts)
	if err != nil {
		unix.Close(perfFD)
		return nil, attachErr(op, errnoFromError(err))
	}
	return link, nil
}

// BpfProgramAttachPerfEvent attaches a loaded program to an already open perf
// event descriptor. On success the link takes ownership of pfd and releases
// it in BpfLinkDestroy; on failure pfd stays open and belongs to the caller.
func BpfProgramAttachPerfEvent(prog *BpfProgram, pfd int) (*BpfLink, error) {
	return BpfProgramAttachPerfEventOpts(prog, pfd, nil)
}

// BpfProgramAttachPerfEventOpts attaches a loaded program to a perf event
// with the given options.
//
// When the kernel supports BPF perf links and ForceIoctlAttach is false, the
// program is attached with BPF_LINK_CREATE, which carries BpfCookie. Otherwise
// the call uses PERF_EVENT_IOC_SET_BPF; a nonzero BpfCookie then returns
// EOPNOTSUPP, matching libbpf's fallback.
func BpfProgramAttachPerfEventOpts(prog *BpfProgram, pfd int, opts *BpfPerfEventOpts) (*BpfLink, error) {
	const op = "bpf_program__attach_perf_event"
	if err := checkAttachProgram(prog, op); err != nil {
		return nil, err
	}
	if pfd < 0 {
		return nil, attachErr(op, unix.EINVAL)
	}
	if opts == nil {
		opts = &BpfPerfEventOpts{}
	}

	if !opts.ForceIoctlAttach && perfLinkSupported() {
		attr := &sys.LinkCreateAttr{
			ProgFD:          uint32(prog.fd),
			TargetFD:        uint32(pfd),
			AttachType:      uint32(BPF_PERF_EVENT),
			PerfEventCookie: opts.BpfCookie,
		}
		linkFD, err := sys.LinkCreate(attr, nil)
		if err != nil {
			return nil, attachErr(op, errnoFromError(err))
		}
		link := &BpfLink{fd: linkFD, perfFD: pfd}
		if !opts.DontEnable {
			if err := unix.IoctlSetInt(pfd, unix.PERF_EVENT_IOC_ENABLE, 0); err != nil {
				unix.Close(linkFD)
				return nil, attachErr(op, errnoFromError(err))
			}
		}
		return link, nil
	}

	if opts.BpfCookie != 0 {
		return nil, attachErr(op, unix.EOPNOTSUPP)
	}
	link := &BpfLink{fd: pfd, perfFD: pfd}
	if err := unix.IoctlSetInt(pfd, unix.PERF_EVENT_IOC_SET_BPF, prog.fd); err != nil {
		return nil, attachErr(op, errnoFromError(err))
	}
	if !opts.DontEnable {
		if err := unix.IoctlSetInt(pfd, unix.PERF_EVENT_IOC_ENABLE, 0); err != nil {
			return nil, attachErr(op, errnoFromError(err))
		}
	}
	return link, nil
}

// attachProbePerfEvent attaches prog to pfd, the perf event of a kprobe or
// uprobe, with opts. On success the link owns pfd and event, the probe's
// tracefs event or nil. On failure the call closes pfd and removes event.
func attachProbePerfEvent(prog *BpfProgram, pfd int, event *legacyEvent, opts *BpfPerfEventOpts) (*BpfLink, error) {
	link, err := BpfProgramAttachPerfEventOpts(prog, pfd, opts)
	if err != nil {
		unix.Close(pfd)
		if event != nil {
			_ = event.remove()
		}
		return nil, err
	}
	link.legacy = event
	return link, nil
}

// BpfProgramAttachRawTracepoint attaches a loaded program to a raw
// tracepoint, such as sys_enter.
func BpfProgramAttachRawTracepoint(prog *BpfProgram, name string) (*BpfLink, error) {
	return BpfProgramAttachRawTracepointOpts(prog, name, nil)
}

// BpfProgramAttachRawTracepointOpts attaches a loaded program to a raw
// tracepoint with the given options. Cookie requires kernel 5.15 or newer.
func BpfProgramAttachRawTracepointOpts(prog *BpfProgram, name string, opts *BpfRawTracepointOpts) (*BpfLink, error) {
	const op = "bpf_program__attach_raw_tracepoint"
	if err := checkAttachProgram(prog, op); err != nil {
		return nil, err
	}
	if name == "" {
		return nil, attachErr(op, unix.EINVAL)
	}
	if opts == nil {
		opts = &BpfRawTracepointOpts{}
	}

	fd, err := sys.RawTracepointOpen(name, prog.fd, opts.Cookie)
	if err != nil {
		return nil, attachErr(op, errnoFromError(err))
	}
	return &BpfLink{fd: fd, perfFD: -1}, nil
}

// BpfProgramAttachKprobeMulti attaches a loaded kprobe.multi or
// kprobe.session program to several functions in one link. Exactly one of
// Pattern, Symbols and Addrs must be set, Cookies cannot be combined with
// Pattern, and at most one of Retprobe and Session may be set; otherwise the
// call returns EINVAL. The link uses BPF_TRACE_KPROBE_SESSION when Session is
// set and BPF_TRACE_KPROBE_MULTI otherwise, and the program must have been
// loaded with that expected attach type. The kernel must support the attach
// type, 5.18 or newer for kprobe multi and 6.10 for sessions; older kernels
// return EINVAL. A symbol the kernel cannot find returns ENOENT.
//
// A Pattern without '*' or '?' is one function name, passed to the kernel
// like a single entry of Symbols, unless UniqueMatch is set. Any other
// Pattern, and every Pattern with UniqueMatch, is resolved to the addresses
// of the matching traceable kernel functions, in the order the selected
// source lists them (tracefs, or /proc/kallsyms on the fallback), which are
// passed like Addrs. Resolution reads tracefs
// available_filter_functions_addrs when the caller can read it, and otherwise
// the names in available_filter_functions with their addresses from
// /proc/kallsyms; both need root on most systems. A file that cannot be
// opened returns its errno, an unparsable tracefs entry returns EINVAL, and
// no matching function returns ENOENT. With UniqueMatch, more than one
// match returns EINVAL, and so does UniqueMatch without a Pattern. The
// Retprobe and Session check follows the resolution. A "+offset" suffix is
// part of the name, not an offset.
func BpfProgramAttachKprobeMulti(prog *BpfProgram, opts *BpfKprobeMultiOpts) (*BpfLink, error) {
	const op = "bpf_program__attach_kprobe_multi"
	if err := checkAttachProgram(prog, op); err != nil {
		return nil, err
	}
	attr, km, err := kprobeMultiLink(prog, opts, resolveKprobePattern)
	if err != nil {
		return nil, attachErr(op, err)
	}

	fd, err := sys.LinkCreate(attr, km)
	if err != nil {
		errno := errnoFromError(err)
		if errors.Is(err, unix.ESRCH) {
			errno = unix.ENOENT
		}
		return nil, &Error{Op: op, Errno: errno}
	}
	return &BpfLink{fd: fd, perfFD: -1}, nil
}

// kprobeMultiLink checks opts and returns the link attribute and arrays of a
// kprobe multi or session link for the loaded prog. It returns EINVAL for nil
// opts, for a Pattern with Symbols, Addrs or Cookies, for neither or both of
// Symbols and Addrs without a Pattern, for UniqueMatch without a Pattern, and
// for both Retprobe and Session. A Pattern with a wildcard, or any Pattern
// with UniqueMatch, is resolved to addresses with resolve, whose error is
// returned as is; with UniqueMatch a resolution to more than one address is
// EINVAL. Both checks come before Retprobe and Session are checked.
func kprobeMultiLink(prog *BpfProgram, opts *BpfKprobeMultiOpts, resolve kprobePatternResolver) (*sys.LinkCreateAttr, *sys.LinkKprobeMulti, error) {
	if opts == nil {
		return nil, nil, unix.EINVAL
	}
	syms, addrs := opts.Symbols, opts.Addrs
	if opts.Pattern != "" {
		if syms != nil || addrs != nil || opts.Cookies != nil {
			return nil, nil, unix.EINVAL
		}
	} else if (len(syms) > 0) == (len(addrs) > 0) || opts.UniqueMatch {
		return nil, nil, unix.EINVAL
	}

	switch {
	case opts.Pattern == "":
	case !hasGlobWildcard(opts.Pattern) && !opts.UniqueMatch:
		syms = []string{opts.Pattern}
	default:
		resolved, err := resolve(opts.Pattern)
		if err != nil {
			return nil, nil, err
		}
		if opts.UniqueMatch && len(resolved) != 1 {
			return nil, nil, fmt.Errorf("failed to find a unique match for %q (%d matches): %w", opts.Pattern, len(resolved), unix.EINVAL)
		}
		addrs = resolved
	}
	if opts.Retprobe && opts.Session {
		return nil, nil, unix.EINVAL
	}

	attachType := BPF_TRACE_KPROBE_MULTI
	if opts.Session {
		attachType = BPF_TRACE_KPROBE_SESSION
	}
	km := &sys.LinkKprobeMulti{
		Syms:    syms,
		Addrs:   addrs,
		Cookies: opts.Cookies,
	}
	if opts.Retprobe {
		km.Flags = BPF_F_KPROBE_MULTI_RETURN
	}
	attr := &sys.LinkCreateAttr{
		ProgFD:     uint32(prog.fd),
		AttachType: uint32(attachType),
	}
	return attr, km, nil
}

// BpfProgramAttachUprobeMulti attaches a loaded program to several locations
// in binaryPath through one uprobe multi link, and returns a link the caller
// releases with BpfLinkDestroy. The link pins, unpins and detaches like the
// other BPF links.
//
// opts selects the locations with Syms or Offsets and may add one reference
// counter offset and one BPF cookie per location. Retprobe calls the program
// when the functions return; Session calls it on entry and, unless the entry
// run returns nonzero, on return. pid 0 probes the calling process, a
// positive pid probes that process, and a negative pid probes every process.
//
// The kernel must support uprobe multi links (Linux 6.6 or newer, 6.13 for
// Session), and the program must have been loaded with the expected attach
// type BPF_TRACE_UPROBE_MULTI, or BPF_TRACE_UPROBE_SESSION for Session; the
// kernel rejects other programs and older kernels with EINVAL.
//
// funcPattern, the alternative to the locations in opts, selects every
// function in binaryPath whose symbol name matches it: '*' matches any run of
// characters and '?' any one character. The static symbol table is searched
// first and the dynamic one only when the static table is missing or has no
// match; the probes follow the symbol table order. With a pattern, a
// binaryPath without a slash is searched for as BpfProgramAttachUprobeOpts
// does, and the link names the path found; Syms and Offsets use binaryPath as
// given. A pattern that matches nothing returns ENOENT, and a binaryPath that
// is not an ELF file returns EINVAL.
//
// The call returns EINVAL for an unloaded program, an empty binaryPath, a
// pattern combined with Syms, Offsets, RefCtrOffsets or Cookies, no locations
// at all, both Syms and Offsets, RefCtrOffsets or Cookies whose length is not
// the probe count, or both Retprobe and Session. A symbol missing from
// binaryPath returns ENOENT.
func BpfProgramAttachUprobeMulti(prog *BpfProgram, pid int, binaryPath string, funcPattern string, opts *BpfUprobeMultiOpts) (*BpfLink, error) {
	const op = "bpf_program__attach_uprobe_multi"
	if err := checkAttachProgram(prog, op); err != nil {
		return nil, err
	}
	attr, um, err := uprobeMultiLink(prog, pid, binaryPath, funcPattern, opts)
	if err != nil {
		return nil, attachErr(op, err)
	}

	fd, err := sys.LinkCreateUprobeMulti(attr, um)
	if err != nil {
		return nil, attachErr(op, err)
	}
	return &BpfLink{fd: fd, perfFD: -1}, nil
}

// uprobeMultiLink checks the inputs, resolves the probe locations and returns
// the link attribute and arrays of a uprobe multi or session link for the
// loaded prog. A nil opts has no explicit locations.
func uprobeMultiLink(prog *BpfProgram, pid int, binaryPath, funcPattern string, opts *BpfUprobeMultiOpts) (*sys.LinkCreateAttr, *sys.LinkUprobeMulti, error) {
	if opts == nil {
		opts = &BpfUprobeMultiOpts{}
	}
	if err := checkUprobeMultiInputs(binaryPath, funcPattern, opts); err != nil {
		return nil, nil, err
	}
	path, offsets, err := uprobeMultiOffsets(binaryPath, funcPattern, opts)
	if err != nil {
		return nil, nil, err
	}

	attachType := BPF_TRACE_UPROBE_MULTI
	if opts.Session {
		attachType = BPF_TRACE_UPROBE_SESSION
	}
	um := &sys.LinkUprobeMulti{
		Path:          path,
		Offsets:       offsets,
		RefCtrOffsets: opts.RefCtrOffsets,
		Cookies:       opts.Cookies,
	}
	if opts.Retprobe {
		um.Flags = BPF_F_UPROBE_MULTI_RETURN
	}
	if pid == 0 {
		pid = os.Getpid()
	}
	if pid > 0 {
		um.PID = uint32(pid)
	}

	attr := &sys.LinkCreateAttr{
		ProgFD:     uint32(prog.fd),
		AttachType: uint32(attachType),
	}
	return attr, um, nil
}

// checkUprobeMultiInputs applies the uprobe multi input rules: a path is
// required; a pattern excludes every explicit array; without a pattern,
// exactly one of Syms and Offsets is set and the optional arrays match its
// length; Retprobe excludes Session.
func checkUprobeMultiInputs(binaryPath, funcPattern string, opts *BpfUprobeMultiOpts) error {
	cnt := len(opts.Syms)
	if cnt == 0 {
		cnt = len(opts.Offsets)
	}

	if binaryPath == "" {
		return unix.EINVAL
	}
	if funcPattern == "" && cnt == 0 {
		return unix.EINVAL
	}
	if funcPattern != "" {
		if cnt != 0 || len(opts.RefCtrOffsets) != 0 || len(opts.Cookies) != 0 {
			return unix.EINVAL
		}
	} else {
		if len(opts.Syms) != 0 && len(opts.Offsets) != 0 {
			return unix.EINVAL
		}
		if !optionalArrayLen(len(opts.RefCtrOffsets), cnt) || !optionalArrayLen(len(opts.Cookies), cnt) {
			return unix.EINVAL
		}
	}
	if opts.Retprobe && opts.Session {
		return unix.EINVAL
	}
	return nil
}

// optionalArrayLen reports whether an optional per-probe array of length n is
// absent or has one entry per probe.
func optionalArrayLen(n, cnt int) bool {
	return n == 0 || n == cnt
}

// uprobeMultiOffsets returns the path the link names and the probe offsets:
// the offsets of the functions matching funcPattern, in the binary
// resolveFullPath finds for a binaryPath without a slash; otherwise
// binaryPath itself with Offsets as given, or with the file offset of each
// name in Syms, resolved in order.
func uprobeMultiOffsets(binaryPath, funcPattern string, opts *BpfUprobeMultiOpts) (string, []uint64, error) {
	if funcPattern != "" {
		path := binaryPath
		if !strings.Contains(path, "/") {
			resolved, err := resolveFullPath(path)
			if err != nil {
				return "", nil, err
			}
			path = resolved
		}
		offsets, err := elfResolvePatternOffsets(path, funcPattern)
		if err != nil {
			return "", nil, err
		}
		return path, offsets, nil
	}
	if len(opts.Syms) == 0 {
		return binaryPath, opts.Offsets, nil
	}

	f, err := elf.Open(binaryPath)
	if err != nil {
		return "", nil, err
	}
	defer f.Close()

	offsets := make([]uint64, len(opts.Syms))
	for i, sym := range opts.Syms {
		offset, err := elfFuncOffset(f, binaryPath, sym)
		if err != nil {
			return "", nil, err
		}
		offsets[i] = offset
	}
	return binaryPath, offsets, nil
}

// BpfProgramAttachTrace attaches a loaded fentry, fexit, fmod_ret or tp_btf
// program to the function resolved at load time.
func BpfProgramAttachTrace(prog *BpfProgram) (*BpfLink, error) {
	return BpfProgramAttachTraceOpts(prog, nil)
}

// BpfProgramAttachTraceOpts attaches a loaded tracing program with the given
// options. BpfCookie is passed to the program through
// bpf_get_attach_cookie.
func BpfProgramAttachTraceOpts(prog *BpfProgram, opts *BpfTraceOpts) (*BpfLink, error) {
	const op = "bpf_program__attach_trace"
	if err := checkAttachProgram(prog, op); err != nil {
		return nil, err
	}
	if opts == nil {
		opts = &BpfTraceOpts{}
	}

	attr := &sys.LinkCreateAttr{
		ProgFD:        uint32(prog.fd),
		AttachType:    uint32(prog.expectedAttachType),
		TracingCookie: opts.BpfCookie,
	}
	fd, err := sys.LinkCreate(attr, nil)
	if err != nil {
		// Kernels before 5.15 only attach tracing programs through the
		// raw tracepoint open command with a NULL name; the link is
		// still a tracing link. The raw command has no cookie support.
		if errors.Is(err, unix.EINVAL) && opts.BpfCookie == 0 {
			fd, err = sys.RawTracepointOpenProgram(prog.fd, 0)
		}
		if err != nil {
			return nil, attachErr(op, errnoFromError(err))
		}
	}
	return &BpfLink{fd: fd, perfFD: -1}, nil
}

// BpfProgramAttachLsm attaches a loaded LSM program to the hook resolved at
// load time.
func BpfProgramAttachLsm(prog *BpfProgram) (*BpfLink, error) {
	link, err := BpfProgramAttachTraceOpts(prog, nil)
	if err != nil {
		return nil, &Error{Op: "bpf_program__attach_lsm", Errno: errnoFromError(err)}
	}
	return link, nil
}

// BpfProgramAttach attaches a loaded program using the section name, like the
// library's automatic attach. A program without a section definition,
// because none matched its section or BpfProgramSetType dropped it, returns
// EOPNOTSUPP whether it is loaded or not, and any other program that is not
// loaded returns EINVAL. The section's definition in the SEC table decides
// the attach: kprobe, kretprobe, kprobe.multi, kretprobe.multi,
// kprobe.session, ksyscall, kretsyscall, uprobe, uretprobe, uprobe.multi,
// uretprobe.multi, uprobe.session, usdt, tracepoint, tp, raw_tracepoint,
// raw_tp, fentry, fexit, fmod_ret, fsession, tp_btf, lsm, iter, which gets the
// default iterator, and freplace, which attaches to the function it was
// loaded against, as libbpf's attach_trace does. The fentry, fexit,
// fmod_ret, fsession, tp_btf, lsm, iter and freplace attaches use the target
// resolved at load, so their bare sections attach too.
//
// The text after kprobe.multi/, kretprobe.multi/ and kprobe.session/ is a
// BpfKprobeMultiOpts Pattern, so "kprobe.multi/do_sys_open*" attaches to
// every matching function and a name without wildcards to that function.
// The text after ksyscall/ and kretsyscall/ is a system call name for
// BpfProgramAttachKsyscall, with Retprobe set for kretsyscall.
//
// The text after fentry.multi/, fexit.multi/ and fsession.multi/, and after
// their sleepable .s forms, is a BpfProgramAttachTracingMulti pattern, cut at
// the first byte outside [a-zA-Z0-9_.*?:], so "fentry.multi/vfs_*" attaches
// to every traceable vmlinux function it matches and
// "fentry.multi/module:func_*" to those of the module; a target that starts
// with another byte returns EINVAL.
//
// A uprobe.multi, uretprobe.multi or uprobe.session section, or its sleepable
// .s form, reads "<type>/<binary>:<pattern>": the binary is everything up to
// the first ':' after the first '/', and the pattern everything after that
// ':' up to a newline. The call is BpfProgramAttachUprobeMulti for every
// process (pid -1) with that binary and pattern, Retprobe for a type that
// starts with uretprobe.multi and Session for one that starts with
// uprobe.session. A name with a binary and no pattern, such as
// "uprobe.multi/bin" or "uprobe.multi/bin:", returns EINVAL.
//
// A usdt section reads "usdt/<path>:<provider>:<name>": after "usdt/", the
// path runs up to the first ':', the provider up to the next ':' and the
// name up to the ':' after that or the end, so text after a third ':' is
// ignored. The call is BpfProgramAttachUsdt for every process (pid -1) with
// that path, provider and name and no options, so a path without a '/' is
// searched for as there. A usdt section with a missing or empty field, such
// as "usdt/bin:provider" or "usdt/bin::name", returns EINVAL with the
// expected form in the error's Log. So does every usdt.s section, bare or
// not, because its name does not start with "usdt/"; BpfProgramAttachUsdt
// attaches a sleepable USDT program.
//
// A section without a definition, such as "ksyscallx" or
// "uprobe.multix/bin:func", returns EOPNOTSUPP, and so do the sections
// without an automatic attach: socket, sk_reuseport, tc, tcx, netkit,
// netfilter, classifier, action, lsm_cgroup, syscall, the xdp and
// xdp.frags forms, perf_event, the lwt forms, sockops, sk_skb, sk_msg,
// lirc_mode2, flow_dissector, the cgroup_skb and cgroup forms, struct_ops
// and sk_lookup. So do the other bare sections, such as "kprobe",
// "kprobe.multi", "fentry.multi", "ksyscall", "usdt", "tp" or "raw_tp", and
// a uprobe multi section without a binary, such as "uprobe.multi/:func":
// libbpf's section attach returns success without a link for them, and
// bpf_program__attach reports a missing link as EOPNOTSUPP.
func BpfProgramAttach(prog *BpfProgram) (*BpfLink, error) {
	const op = "bpf_program__attach"
	if prog == nil {
		return nil, &Error{Op: op, Errno: unix.EINVAL}
	}
	if prog.secDef == nil {
		return nil, attachErr(op, unix.EOPNOTSUPP)
	}
	if err := checkAttachProgram(prog, op); err != nil {
		return nil, err
	}

	def := *prog.secDef
	switch def.sec {
	case "tp_btf+", "tp_btf.s+", "fentry+", "fmod_ret+", "fexit+",
		"fentry.s+", "fmod_ret.s+", "fexit.s+", "fsession+", "fsession.s+",
		"freplace+":
		return BpfProgramAttachTrace(prog)
	case "lsm+", "lsm.s+":
		return BpfProgramAttachLsm(prog)
	case "iter+", "iter.s+":
		return BpfProgramAttachIter(prog, nil)
	case "uprobe.multi+", "uretprobe.multi+", "uprobe.session+",
		"uprobe.multi.s+", "uretprobe.multi.s+", "uprobe.session.s+":
		return attachUprobeMultiSection(prog, op)
	case "fentry.multi+", "fexit.multi+", "fsession.multi+",
		"fentry.multi.s+", "fexit.multi.s+", "fsession.multi.s+":
		return attachTracingMultiSection(prog, def, op)
	case "usdt+", "usdt.s+":
		return attachUsdtSection(prog, op)
	}

	target, bare := def.target(prog.sectionName)
	if bare {
		return nil, attachErr(op, unix.EOPNOTSUPP)
	}
	switch def.sec {
	case "kprobe+", "kretprobe+":
		retprobe := def.sec == "kretprobe+"
		funcName, offset := splitFuncOffset(target)
		if funcName == "" || retprobe && offset != 0 {
			return nil, attachErr(op, unix.EINVAL)
		}
		return BpfProgramAttachKprobeOpts(prog, funcName, &BpfKprobeOpts{Retprobe: retprobe, Offset: offset})
	case "kprobe.multi+", "kretprobe.multi+", "kprobe.session+":
		return BpfProgramAttachKprobeMulti(prog, kprobeMultiSectionOpts(def.sec, target))
	case "ksyscall+", "kretsyscall+":
		return BpfProgramAttachKsyscall(prog, target, &BpfKsyscallOpts{Retprobe: def.sec == "kretsyscall+"})
	case "uprobe+", "uretprobe+", "uprobe.s+", "uretprobe.s+":
		return attachUprobeSection(prog, op, target, strings.HasPrefix(def.sec, "uretprobe"))
	case "tracepoint+", "tp+", "tracepoint.s+", "tp.s+":
		category, name, ok := strings.Cut(target, "/")
		if !ok {
			return nil, attachErr(op, unix.EINVAL)
		}
		return BpfProgramAttachTracepoint(prog, category, name)
	case "raw_tracepoint+", "raw_tp+", "raw_tracepoint.s+", "raw_tp.s+",
		"raw_tracepoint.w+", "raw_tp.w+":
		return BpfProgramAttachRawTracepoint(prog, target)
	default:
		return nil, attachErr(op, unix.EOPNOTSUPP)
	}
}

// attachUprobeSection attaches prog through a uprobe, uretprobe or sleepable
// uprobe section whose target, the text after the first '/', is
// "<binary>:<function>[+<offset>]". The binary is everything before the last
// ':'. A target without a ':', or a uretprobe with an offset, returns
// EINVAL; op names the auto attach in those errors.
func attachUprobeSection(prog *BpfProgram, op, target string, retprobe bool) (*BpfLink, error) {
	sep := strings.LastIndexByte(target, ':')
	if sep < 0 {
		return nil, attachErr(op, unix.EINVAL)
	}
	funcName, offset := splitFuncOffset(target[sep+1:])
	if retprobe && offset != 0 {
		return nil, attachErr(op, unix.EINVAL)
	}
	return BpfProgramAttachUprobeOpts(prog, -1, target[:sep], offset, &BpfUprobeOpts{
		Retprobe: retprobe,
		FuncName: funcName,
	})
}

// attachUprobeMultiSection attaches prog through its uprobe multi section
// name; see BpfProgramAttach. The section matched one of the six uprobe
// multi definitions, so the type before the first '/' is one of them. op
// names the auto attach in the errors that are not
// BpfProgramAttachUprobeMulti's.
func attachUprobeMultiSection(prog *BpfProgram, op string) (*BpfLink, error) {
	probeType, binary, pattern, n := parseUprobeMultiSection(prog.sectionName)
	switch n {
	case 1:
		return nil, attachErr(op, unix.EOPNOTSUPP)
	case 3:
		return BpfProgramAttachUprobeMulti(prog, -1, binary, pattern, uprobeMultiSectionOpts(probeType))
	default:
		return nil, attachErr(op, unix.EINVAL)
	}
}

// uprobeMultiSectionOpts returns the options of a uprobe multi section whose
// probe type, the text before the first '/', is probeType: Retprobe when it
// starts with uretprobe.multi and Session when it starts with
// uprobe.session, so the sleepable .s forms behave like the others.
func uprobeMultiSectionOpts(probeType string) *BpfUprobeMultiOpts {
	return &BpfUprobeMultiOpts{
		Retprobe: strings.HasPrefix(probeType, "uretprobe.multi"),
		Session:  strings.HasPrefix(probeType, "uprobe.session"),
	}
}

// parseUprobeMultiSection splits a uprobe multi section name the way
// sscanf(sec, "%m[^/]/%m[^:]:%m[^\n]", ...) does in libbpf: the probe type
// runs up to the first '/', the binary from there up to the next ':', and
// the pattern from there up to a newline. n is the number of fields filled,
// as sscanf returns it; an empty field ends the scan, so a name without a
// '/' or with nothing between the '/' and the ':' fills one field and a name
// without a ':' or a pattern fills two.
func parseUprobeMultiSection(sec string) (probeType, binary, pattern string, n int) {
	probeType, rest, ok := scanUntil(sec, '/')
	if probeType == "" {
		return "", "", "", 0
	}
	if !ok {
		return probeType, "", "", 1
	}
	binary, rest, ok = scanUntil(rest, ':')
	if binary == "" {
		return probeType, "", "", 1
	}
	if !ok {
		return probeType, binary, "", 2
	}
	pattern, _, _ = scanUntil(rest, '\n')
	if pattern == "" {
		return probeType, binary, "", 2
	}
	return probeType, binary, pattern, 3
}

// scanUntil returns the text of s before the first stop byte, as a scanf
// %[^stop] conversion reads it, and the text after that byte. ok reports
// whether the byte was found and consumed, as the literal that follows the
// conversion in the format would be.
func scanUntil(s string, stop byte) (field, rest string, ok bool) {
	i := strings.IndexByte(s, stop)
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+1:], true
}

// kprobeMultiSectionOpts returns the kprobe multi options of a section that
// matched sec, the kprobe.multi+, kretprobe.multi+ or kprobe.session+
// definition. The target after the '/' is the pattern, cut at the first
// byte outside [a-zA-Z0-9_.*?], as libbpf's section parser does; a
// "+offset" suffix is not part of the pattern. An empty target leaves no
// function and fails the attach with EINVAL.
func kprobeMultiSectionOpts(sec, target string) *BpfKprobeMultiOpts {
	return &BpfKprobeMultiOpts{
		Pattern:  kprobeSectionPattern(target),
		Retprobe: sec == "kretprobe.multi+",
		Session:  sec == "kprobe.session+",
	}
}

// kprobeSectionPattern cuts target at the first byte libbpf's
// [a-zA-Z0-9_.*?] section scan does not accept.
func kprobeSectionPattern(target string) string {
	return cutSectionPattern(target, "")
}

// cutSectionPattern cuts target at the first byte a scanf
// %[a-zA-Z0-9_.*?<extra>] conversion does not accept, extra being further
// accepted bytes, such as the ':' of a module-qualified tracing multi
// pattern.
func cutSectionPattern(target, extra string) string {
	for i := 0; i < len(target); i++ {
		c := target[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '_', c == '.', c == '*', c == '?', strings.IndexByte(extra, c) >= 0:
			continue
		}
		return target[:i]
	}
	return target
}

// checkAttachProgram rejects a nil or unloaded program.
func checkAttachProgram(prog *BpfProgram, op string) error {
	if prog == nil || prog.fd < 0 {
		return &Error{Op: op, Errno: unix.EINVAL}
	}
	return nil
}

// splitFuncOffset splits "name+123" into name and 123. A suffix that is not a
// decimal number is part of the name, matching libbpf's section parser.
func splitFuncOffset(spec string) (string, uint64) {
	plus := strings.LastIndexByte(spec, '+')
	if plus < 0 {
		return spec, 0
	}
	offset, err := strconv.ParseUint(spec[plus+1:], 10, 64)
	if err != nil {
		return spec, 0
	}
	return spec[:plus], offset
}

// attachErr wraps a syscall error for an attach operation.
func attachErr(op string, err error) error {
	return &Error{Op: op, Errno: errnoFromError(err)}
}
