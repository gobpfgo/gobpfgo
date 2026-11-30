// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: bpf_program__attach, attach_kprobe, attach_uprobe, attach_ksyscall, attach_tp, attach_raw_tp, attach_trace, attach_lsm, attach_iter, attach_kprobe_multi, attach_kprobe_session, attach_uprobe_multi

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"strings"

	"golang.org/x/sys/unix"
)

// BpfProgramAttach attaches a loaded program using the section name, like the
// library's automatic attach. A program a custom section handler matched
// attaches through the handler's ProgAttachFn, as LibbpfProgAttachFn
// describes, and one that matched the fallback handler through the
// fallback handler registered now. Otherwise the section's definition in
// the SEC table decides the attach: kprobe, kretprobe, kprobe.multi, kretprobe.multi,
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
// and sk_lookup, a program BpfProgramSetType dropped the definition of and
// a custom handler without a ProgAttachFn. Those return EOPNOTSUPP whether
// the program is loaded or not, because the attach is looked up before the
// program's descriptor is checked; any other program that is not loaded
// returns EINVAL. A loaded program in one of the other bare sections, such
// as "kprobe", "kprobe.multi", "fentry.multi", "ksyscall", "usdt", "tp" or
// "raw_tp", or in a uprobe multi section without a binary, such as
// "uprobe.multi/:func", returns EOPNOTSUPP too: libbpf's section attach
// returns success without a link for them, and bpf_program__attach reports
// a missing link as EOPNOTSUPP, as BpfProgramAttach does for a
// ProgAttachFn that returns neither a link nor an error.
func BpfProgramAttach(prog *BpfProgram) (*BpfLink, error) {
	const op = "bpf_program__attach"
	if prog == nil {
		return nil, &Error{Op: op, Errno: unix.EINVAL}
	}
	attach := progAttachFn(prog)
	if attach == nil {
		return nil, attachErr(op, unix.EOPNOTSUPP)
	}
	if err := checkAttachProgram(prog, op); err != nil {
		return nil, err
	}
	link, err := attach(prog)
	if err != nil {
		return nil, err
	}
	if link == nil {
		return nil, attachErr(op, unix.EOPNOTSUPP)
	}
	return link, nil
}

// progAttachFn returns the automatic attach of prog: its custom handler's,
// as handlerAttachFn gives it, or its SEC table entry's, as secAttachFn
// gives it, or nil for a program without either.
func progAttachFn(prog *BpfProgram) func(*BpfProgram) (*BpfLink, error) {
	switch {
	case prog.handler != nil:
		return handlerAttachFn(prog)
	case prog.secDef != nil:
		return secAttachFn(*prog.secDef)
	}
	return nil
}

// secAttachFn returns the automatic attach of the SEC table entry def, nil
// for the entries libbpf's table has no attach function for: every exact
// entry, lsm_cgroup and the struct_ops forms.
func secAttachFn(def secDef) func(*BpfProgram) (*BpfLink, error) {
	const op = "bpf_program__attach"
	switch def.sec {
	case "tp_btf+", "tp_btf.s+", "fentry+", "fmod_ret+", "fexit+",
		"fentry.s+", "fmod_ret.s+", "fexit.s+", "fsession+", "fsession.s+",
		"freplace+":
		return BpfProgramAttachTrace
	case "lsm+", "lsm.s+":
		return BpfProgramAttachLsm
	case "iter+", "iter.s+":
		return func(prog *BpfProgram) (*BpfLink, error) { return BpfProgramAttachIter(prog, nil) }
	case "uprobe.multi+", "uretprobe.multi+", "uprobe.session+",
		"uprobe.multi.s+", "uretprobe.multi.s+", "uprobe.session.s+":
		return func(prog *BpfProgram) (*BpfLink, error) { return attachUprobeMultiSection(prog, op) }
	case "fentry.multi+", "fexit.multi+", "fsession.multi+",
		"fentry.multi.s+", "fexit.multi.s+", "fsession.multi.s+":
		return func(prog *BpfProgram) (*BpfLink, error) { return attachTracingMultiSection(prog, def, op) }
	case "usdt+", "usdt.s+":
		return func(prog *BpfProgram) (*BpfLink, error) { return attachUsdtSection(prog, op) }
	case "kprobe+", "kretprobe+", "kprobe.multi+", "kretprobe.multi+", "kprobe.session+",
		"ksyscall+", "kretsyscall+", "uprobe+", "uretprobe+", "uprobe.s+", "uretprobe.s+",
		"tracepoint+", "tp+", "tracepoint.s+", "tp.s+",
		"raw_tracepoint+", "raw_tp+", "raw_tracepoint.s+", "raw_tp.s+",
		"raw_tracepoint.w+", "raw_tp.w+":
		return func(prog *BpfProgram) (*BpfLink, error) { return attachTargetSection(prog, def, op) }
	}
	return nil
}

// attachTargetSection attaches prog through its section, which matched
// def, one of the '+' entries whose target follows the '/': a kprobe,
// kprobe multi, ksyscall, uprobe, tracepoint or raw tracepoint form. The
// bare section names no target and returns EOPNOTSUPP; op names the auto
// attach in that error and in the parse errors.
func attachTargetSection(prog *BpfProgram, def secDef, op string) (*BpfLink, error) {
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
	default:
		return BpfProgramAttachRawTracepoint(prog, target)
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
