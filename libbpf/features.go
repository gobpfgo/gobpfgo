// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/features.c
// libbpf-source: src/libbpf_probes.c
// libbpf-source: src/libbpf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: kernel_supports, struct kern_feature_cache, probe_kern_bpf_cookie, probe_uprobe_multi_link, probe_kern_btf_decl_tag, probe_kern_btf_type_tag, probe_kern_btf_enum64, probe_kern_btf_qmark_datasec, probe_kern_btf_float, probe_kern_btf_func, probe_kern_btf_func_global, probe_kern_btf_datasec, probe_kern_btf_layout, probe_kern_arg_ctx_tag, probe_kern_percpu_data, probe_ldimm64_full_range_off, probe_kern_fd_array_cnt, feat_supported, probe_fd, libbpf__load_raw_btf, libbpf__load_raw_btf_hdr

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"sync"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// kernelFeature is one kernel capability the loader probes on first use.
// desc is libbpf's description of the feature. The probe reports whether
// the kernel has the feature, or an error where libbpf's probe fails
// instead of deciding, for example when it cannot create its map without
// privileges; such a feature is missing. The probe sends the BPF token
// tokenFD with each map, program and BTF it loads, or none when it is 0.
//
// The result of a probe without a token is kept for the life of the
// process in the feature itself, like libbpf's global feature cache. An
// object with a token keeps its own results instead, as featureCache
// describes, and kernelSupports picks the cache.
type kernelFeature struct {
	desc  string
	probe func(tokenFD int) (bool, error)
	res   featureResult
}

// featureResult is the outcome of one feature's probe, run once.
type featureResult struct {
	once sync.Once
	ok   bool
}

// get runs probe on the first call and returns whether the feature is
// supported. A probe that fails prints libbpf's warning.
func (r *featureResult) get(f *kernelFeature, tokenFD int) bool {
	r.once.Do(func() {
		ok, err := f.probe(tokenFD)
		if err != nil {
			prWarn("Detection of kernel %s support failed: %s\n", f.desc, libbpfErrstr(errnoFromError(err)))
		}
		r.ok = ok && err == nil
	})
	return r.ok
}

// supported probes the feature without a token on the first call, for the
// whole process, and reports whether the kernel has it.
func (f *kernelFeature) supported() bool {
	return f.res.get(f, 0)
}

// featureCache holds the feature results of an object that has a BPF
// token. Each feature is probed on its first use with the token, whatever
// the process-wide results say, because the token may allow what the
// process may not; the results last as long as the object.
type featureCache struct {
	tokenFD int

	mu  sync.Mutex
	res map[*kernelFeature]*featureResult
}

// newFeatureCache returns an empty cache whose probes send tokenFD.
func newFeatureCache(tokenFD int) *featureCache {
	return &featureCache{tokenFD: tokenFD, res: make(map[*kernelFeature]*featureResult)}
}

// supported probes f with the cache's token on its first use and reports
// whether the kernel has it. The lock covers the lookup only, so the probe
// of one feature does not hold up another's, and a probe could ask the
// cache for another feature.
func (c *featureCache) supported(f *kernelFeature) bool {
	c.mu.Lock()
	r := c.res[f]
	if r == nil {
		r = &featureResult{}
		c.res[f] = r
	}
	c.mu.Unlock()
	return r.get(f, c.tokenFD)
}

// kernelSupports reports whether the kernel has f for the loads of obj:
// from obj's own cache when the prepare gave it a BPF token, and from the
// process-wide results otherwise, or when obj is nil.
func kernelSupports(obj *BpfObject, f *kernelFeature) bool {
	if obj != nil && obj.featCache != nil {
		return obj.featCache.supported(f)
	}
	return f.supported()
}

// featureFn returns kernelSupports for obj and f as a function, for the
// steps that take the answer as one and ask only when they need it.
func featureFn(obj *BpfObject, f *kernelFeature) func() bool {
	return func() bool {
		return kernelSupports(obj, f)
	}
}

// infallible adapts a probe that only learns whether the kernel took what it
// was given, as libbpf's probes that end in probe_fd do, and so never fails.
func infallible(probe func(tokenFD int) bool) func(int) (bool, error) {
	return func(tokenFD int) (bool, error) {
		return probe(tokenFD), nil
	}
}

// setProgToken gives a BPF_PROG_LOAD the BPF token tokenFD, with
// BPF_F_TOKEN_FD in its flags, as libbpf does for every load that has one;
// 0 leaves attr as it is.
func setProgToken(attr *sys.ProgLoadAttr, tokenFD int) {
	if tokenFD != 0 {
		attr.ProgTokenFD = int32(tokenFD)
		attr.ProgFlags |= BPF_F_TOKEN_FD
	}
}

// setMapToken gives a BPF_MAP_CREATE the BPF token tokenFD, with
// BPF_F_TOKEN_FD in its flags, as libbpf does for every map it creates
// with one; 0 leaves attr as it is.
func setMapToken(attr *sys.MapCreateAttr, tokenFD int) {
	if tokenFD != 0 {
		attr.MapTokenFD = int32(tokenFD)
		attr.MapFlags |= BPF_F_TOKEN_FD
	}
}

var (
	// featBpfCookie is the BPF cookie capability behind
	// LINUX_HAS_BPF_COOKIE and the USDT spec ID lookup.
	featBpfCookie = kernelFeature{desc: "BPF cookie support", probe: infallible(probeBpfCookie)}
	// featUprobeMultiLink is a uprobe multi link with process PID
	// filtering, which USDT attachment uses for all call sites at once.
	featUprobeMultiLink = kernelFeature{desc: "BPF multi-uprobe link support", probe: probeUprobeMultiLink}
	// featBtfDeclTag is BTF_KIND_DECL_TAG in BPF_BTF_LOAD. Without it the
	// load passes the kernel a copy of the object BTF in which every decl
	// tag is an INT.
	featBtfDeclTag = kernelFeature{desc: "BTF_KIND_DECL_TAG support", probe: infallible(probeBtfDeclTag)}
	// featBtfTypeTag is BTF_KIND_TYPE_TAG in BPF_BTF_LOAD. Without it
	// every type tag in the copy is an unnamed CONST.
	featBtfTypeTag = kernelFeature{desc: "BTF_KIND_TYPE_TAG support", probe: infallible(probeBtfTypeTag)}
	// featBtfEnum64 is BTF_KIND_ENUM64 in BPF_BTF_LOAD. Without it every
	// ENUM64 in the copy is a UNION of placeholder INT members and no ENUM
	// has the kind flag that marks it signed.
	featBtfEnum64 = kernelFeature{desc: "BTF_KIND_ENUM64 support", probe: infallible(probeBtfEnum64)}
	// featBtfQmarkDatasec is a DATASEC name that starts with '?' in
	// BPF_BTF_LOAD. Without it such names start with '_' in the copy.
	featBtfQmarkDatasec = kernelFeature{desc: "BTF DATASEC names starting from '?'", probe: infallible(probeBtfQmarkDatasec)}
	// featBtfFloat is BTF_KIND_FLOAT in BPF_BTF_LOAD. Without it every
	// FLOAT in the copy is an anonymous empty STRUCT of the same size.
	featBtfFloat = kernelFeature{desc: "BTF_KIND_FLOAT support", probe: infallible(probeBtfFloat)}
	// featBtfFunc is BTF_KIND_FUNC and BTF_KIND_FUNC_PROTO in
	// BPF_BTF_LOAD. Without it every prototype in the copy is an ENUM of
	// its parameters and every function a TYPEDEF of its prototype.
	featBtfFunc = kernelFeature{desc: "BTF functions", probe: infallible(probeBtfFunc)}
	// featBtfGlobalFunc is a FUNC with global linkage in BPF_BTF_LOAD.
	// Without it every function in the copy is static.
	featBtfGlobalFunc = kernelFeature{desc: "BTF global function", probe: infallible(probeBtfGlobalFunc)}
	// featBtfDatasec is BTF_KIND_VAR and BTF_KIND_DATASEC in
	// BPF_BTF_LOAD. Without it every variable in the copy is a one-byte
	// INT and every DATASEC a STRUCT of its variables.
	featBtfDatasec = kernelFeature{desc: "BTF data section and variable", probe: infallible(probeBtfDatasec)}
	// featBtfLayout is a BTF header with a layout section in
	// BPF_BTF_LOAD. Without it the copy has no layout section.
	featBtfLayout = kernelFeature{desc: "kernel supports BTF layout", probe: infallible(probeBtfLayout)}
	// featArgCtxTag is the verifier's own support for the arg:ctx decl
	// tag on a global function argument. Without it the load rewrites the
	// tagged arguments' BTF types to the program's context struct.
	featArgCtxTag = kernelFeature{desc: "kernel-side __arg_ctx tag", probe: infallible(probeArgCtxTag)}
	// featPercpuData is global per-CPU data: a program may load the value
	// of a per-CPU array directly, which .percpu variables need. Without it
	// the load does not create the per-CPU data maps.
	featPercpuData = kernelFeature{desc: "kernel supports percpu data", probe: probePercpuData}
	// featLdimm64FullRangeOff is a verifier that takes an ld_imm64 of a
	// map value at any offset, which lets the load place the global
	// __arena variables at the end of the arena.
	featLdimm64FullRangeOff = kernelFeature{desc: "full range LDIMM64 support", probe: probeLdimm64FullRangeOff}
	// featFdArrayCnt is fd_array_cnt in BPF_PROG_LOAD: a continuous fd
	// array whose maps the kernel binds to the program. The load binds an
	// object's arena to each of its programs this way.
	featFdArrayCnt = kernelFeature{desc: "continuous fd_array (fd_array_cnt)", probe: probeFdArrayCnt}
	// featSyscallWrapper is a kernel whose syscalls enter through
	// arch-specific wrappers, CONFIG_ARCH_HAS_SYSCALL_WRAPPER, behind
	// LINUX_HAS_SYSCALL_WRAPPER. The probe needs root or CAP_PERFMON and
	// makes no bpf() call, so a token changes nothing.
	featSyscallWrapper = kernelFeature{desc: "Kernel using syscall wrapper", probe: infallible(func(int) bool { return probeSyscallWrapper() })}
	// featPerfLink is BPF_LINK_CREATE with BPF_PERF_EVENT, which attaches
	// a program to a perf event as a link.
	featPerfLink = kernelFeature{desc: "BPF perf link support", probe: infallible(probePerfLink)}
)

// probeBpfCookie reports whether a program can read a BPF cookie: the kernel
// loads a tracepoint program that calls bpf_get_attach_cookie, and accepts a
// BPF perf link, the path that carries the cookie to a single probe. libbpf
// probes the helper alone; both arrived in Linux 5.15, so the result is the
// same on upstream kernels. Without a token the perf link answer is the
// process-wide one; with a token the perf link is probed with it.
func probeBpfCookie(tokenFD int) bool {
	attr := &sys.ProgLoadAttr{
		ProgType: uint32(BPF_PROG_TYPE_TRACEPOINT),
		InsnCnt:  2,
	}
	setProgToken(attr, tokenFD)
	fd, err := sys.ProgLoad(attr, probeHelperInsns(BPF_FUNC_get_attach_cookie), []byte("GPL\x00"), nil, nil, nil, nil)
	if err != nil {
		return false
	}
	unix.Close(fd)
	if tokenFD == 0 {
		return featPerfLink.supported()
	}
	return probePerfLink(tokenFD)
}

// probeUprobeMultiLink reports whether the kernel creates uprobe multi links
// and filters them by process. A two-instruction program loaded for the link
// is attached to "/", which a kernel with the link type rejects with EBADF.
// The first kernels with the link filtered by thread instead of process; the
// fixed ones reject PID -1 with EINVAL before looking at the path. Without
// the fix the feature is reported missing, as USDT attachment picks the link
// at load time and only learns the PID at attach time. A program the kernel
// does not load fails the probe with the load's error.
func probeUprobeMultiLink(tokenFD int) (bool, error) {
	attr := &sys.ProgLoadAttr{
		ProgType:           uint32(BPF_PROG_TYPE_KPROBE),
		InsnCnt:            2,
		ExpectedAttachType: uint32(BPF_TRACE_UPROBE_MULTI),
	}
	setProgToken(attr, tokenFD)
	progFD, err := sys.ProgLoad(attr, probeProgInsns(), []byte("GPL\x00"), nil, nil, nil, nil)
	if err != nil {
		return false, err
	}
	defer unix.Close(progFD)

	if !uprobeMultiProbeFails(progFD, 0, unix.EBADF) {
		return false, nil
	}
	return uprobeMultiProbeFails(progFD, ^uint32(0), unix.EINVAL), nil
}

// probePercpuData reports whether a program can load the value of a per-CPU
// array directly. It creates a one-entry per-CPU array without BTF and loads
// the socket filter of percpuDataProbeInsns on it. A map the kernel does not
// create fails the probe with the creation's error and libbpf's warning.
func probePercpuData(tokenFD int) (bool, error) {
	attr := &sys.MapCreateAttr{
		MapType:    uint32(BPF_MAP_TYPE_PERCPU_ARRAY),
		KeySize:    4,
		ValueSize:  8,
		MaxEntries: 1,
	}
	attr.SetMapName("libbpf_percpu")
	setMapToken(attr, tokenFD)
	mapFD, err := sys.MapCreate(attr, nil)
	if err != nil {
		prWarn("Error in probe_kern_percpu_data(): %s. Couldn't create simple percpu_array map.\n", libbpfErrstr(errnoFromError(err)))
		return false, err
	}
	defer unix.Close(mapFD)

	progAttr := &sys.ProgLoadAttr{
		ProgType: uint32(BPF_PROG_TYPE_SOCKET_FILTER),
		InsnCnt:  4,
	}
	setProgToken(progAttr, tokenFD)
	fd, err := sys.ProgLoad(progAttr, percpuDataProbeInsns(mapFD), []byte("GPL\x00"), nil, nil, nil, nil)
	if err != nil {
		return false, nil
	}
	unix.Close(fd)
	return true, nil
}

// percpuDataProbeInsns returns the program of the per-CPU data probe: r1 =
// the value of map mapFD, r0 = *(u64 *)(r1 + 0), exit.
func percpuDataProbeInsns(mapFD int) []byte {
	insns := make([]byte, 4*bpfInsnLength)
	for i, insn := range []bpfInsn{
		// The two-instruction ld_imm64 of the map value at offset 0.
		{Code: bpfLD | bpfImm | bpfSizeDW, Dst: 1, Src: bpfPseudoMapValue, Imm: int32(mapFD)},
		{},
		{Code: bpfLDX | bpfMem | bpfSizeDW, Dst: 0, Src: 1},
		{Code: bpfJMP | bpfExit},
	} {
		encodeBpfInsn(insns[i*bpfInsnLength:], insn)
	}
	return insns
}

// probeLdimm64FullRangeOff reports whether the verifier takes an ld_imm64
// of a map value at an offset of 1 GiB. It loads that load from a one-byte
// array, which every kernel refuses: a verifier with the old limit says the
// direct value offset is not allowed, one without it that the access is out
// of the value. Any other outcome, a load that succeeds included, reports
// the feature missing. A map the kernel does not create fails the probe with
// the creation's error and libbpf's warning.
func probeLdimm64FullRangeOff(tokenFD int) (bool, error) {
	attr := &sys.MapCreateAttr{
		MapType:    uint32(BPF_MAP_TYPE_ARRAY),
		KeySize:    4,
		ValueSize:  1,
		MaxEntries: 1,
	}
	attr.SetMapName("arr")
	setMapToken(attr, tokenFD)
	mapFD, err := sys.MapCreate(attr, nil)
	if err != nil {
		prWarn("Error in probe_ldimm64_full_range_off(): %s. Couldn't create simple array map.\n", libbpfErrstr(errnoFromError(err)))
		return false, err
	}
	defer unix.Close(mapFD)

	log, loaded := probeLoadLog(ldimm64FullRangeProbeInsns(mapFD), "global_reloc", tokenFD)
	if loaded || bytes.Contains(log, []byte("direct value offset of")) {
		return false, nil
	}
	return bytes.Contains(log, []byte("invalid access to map value pointer")), nil
}

// probeLoadLog loads insns as a socket filter named name, with the BPF
// token tokenFD if it is not 0, and returns whether the kernel accepted it,
// closing the program, or the verifier log of the refusal. As libbpf does,
// the first load sends no log buffer, and only a refused one is retried
// with a 1 KiB log at level 1.
func probeLoadLog(insns []byte, name string, tokenFD int) ([]byte, bool) {
	attr := &sys.ProgLoadAttr{
		ProgType: uint32(BPF_PROG_TYPE_SOCKET_FILTER),
		InsnCnt:  uint32(len(insns) / bpfInsnLength),
	}
	attr.SetProgName(name)
	setProgToken(attr, tokenFD)
	license := []byte("GPL\x00")
	fd, err := sys.ProgLoad(attr, insns, license, nil, nil, nil, nil)
	if err != nil {
		logBuf := make([]byte, 1024)
		attr.LogLevel = 1
		fd, err = sys.ProgLoad(attr, insns, license, logBuf, nil, nil, nil)
		if err != nil {
			return logBuf, false
		}
	}
	unix.Close(fd)
	return nil, true
}

// ldimm64FullRangeProbeInsns returns the program of the full-range offset
// probe: r1 = the value of map mapFD at offset 1 GiB, exit.
func ldimm64FullRangeProbeInsns(mapFD int) []byte {
	insns := make([]byte, 3*bpfInsnLength)
	for i, insn := range []bpfInsn{
		{Code: bpfLD | bpfImm | bpfSizeDW, Dst: 1, Src: bpfPseudoMapValue, Imm: int32(mapFD)},
		{Imm: 1 << 30},
		{Code: bpfJMP | bpfExit},
	} {
		encodeBpfInsn(insns[i*bpfInsnLength:], insn)
	}
	return insns
}

// probeFdArrayCnt reports whether BPF_PROG_LOAD takes fd_array_cnt: it
// loads the two-instruction socket filter of probeProgInsns with an fd
// array of one array map and a count of 1, which a kernel without the
// attribute refuses. A map the kernel does not create fails the probe with
// the creation's error and libbpf's warning.
func probeFdArrayCnt(tokenFD int) (bool, error) {
	attr := &sys.MapCreateAttr{
		MapType:    uint32(BPF_MAP_TYPE_ARRAY),
		KeySize:    4,
		ValueSize:  4,
		MaxEntries: 1,
	}
	attr.SetMapName("libbpf_det_bind")
	setMapToken(attr, tokenFD)
	mapFD, err := sys.MapCreate(attr, nil)
	if err != nil {
		prWarn("Error in probe_kern_fd_array_cnt(): %s. Couldn't create simple array map.\n", libbpfErrstr(errnoFromError(err)))
		return false, err
	}
	defer unix.Close(mapFD)

	fdArray := binary.NativeEndian.AppendUint32(nil, uint32(mapFD))
	progAttr := &sys.ProgLoadAttr{
		ProgType:   uint32(BPF_PROG_TYPE_SOCKET_FILTER),
		InsnCnt:    2,
		FdArrayCnt: 1,
	}
	setProgToken(progAttr, tokenFD)
	fd, err := sys.ProgLoad(progAttr, probeProgInsns(), []byte("GPL\x00"), nil, nil, nil, fdArray)
	if err != nil {
		return false, nil
	}
	unix.Close(fd)
	return true, nil
}

// uprobeMultiProbeFails creates a uprobe multi link on "/" at offset 0 for
// pid and reports whether the kernel rejected it with want.
func uprobeMultiProbeFails(progFD int, pid uint32, want unix.Errno) bool {
	attr := &sys.LinkCreateAttr{
		ProgFD:     uint32(progFD),
		TargetFD:   ^uint32(0),
		AttachType: uint32(BPF_TRACE_UPROBE_MULTI),
	}
	um := &sys.LinkUprobeMulti{Path: "/", Offsets: []uint64{0}, PID: pid}
	linkFD, err := sys.LinkCreateUprobeMulti(attr, um)
	if err == nil {
		unix.Close(linkFD)
		return false
	}
	return errors.Is(err, want)
}

// kernelBTFFeatures returns the BTF features of the running kernel that
// the BTF sanitizer of obj's load depends on, probing each on first use,
// as kernelSupports describes; obj may be nil for the process-wide
// results. The elements are evaluated in order, so the features are asked
// for, and the missing ones probed, in libbpf's order, which the load
// transcript test compares.
func kernelBTFFeatures(obj *BpfObject) btf.KernelFeatures {
	return btf.KernelFeatures{
		GlobalFunc:   kernelSupports(obj, &featBtfGlobalFunc),
		Datasec:      kernelSupports(obj, &featBtfDatasec),
		Float:        kernelSupports(obj, &featBtfFloat),
		Func:         kernelSupports(obj, &featBtfFunc),
		DeclTag:      kernelSupports(obj, &featBtfDeclTag),
		TypeTag:      kernelSupports(obj, &featBtfTypeTag),
		Enum64:       kernelSupports(obj, &featBtfEnum64),
		QmarkDatasec: kernelSupports(obj, &featBtfQmarkDatasec),
		Layout:       kernelSupports(obj, &featBtfLayout),
	}
}

// probeBTFLoad reports whether BPF_BTF_LOAD accepts the BTF blob raw, sent
// with the BPF token tokenFD if it is not 0. The descriptor of an accepted
// blob is closed.
func probeBTFLoad(raw []byte, tokenFD int) bool {
	fd, err := sys.BtfLoad(raw, nil, 0, tokenFD)
	if err != nil {
		return false
	}
	unix.Close(fd)
	return true
}

// probeBtfDeclTag reports whether BPF_BTF_LOAD accepts BTF_KIND_DECL_TAG.
func probeBtfDeclTag(tokenFD int) bool {
	return probeBTFLoad(declTagBTF(), tokenFD)
}

// declTagBTF returns the BTF of the decl tag probe: an int, a static
// variable of it named tag, and a decl tag with the same name on the
// variable itself.
func declTagBTF() []byte {
	const strs = "\x00tag\x00"
	types := []uint32{
		// [1] INT: signed, 32 bits, 4 bytes.
		0, btfTypeInfo(btf.KindInt, 0), 4, 1<<24 | 32,
		// [2] VAR tag of [1], static.
		1, btfTypeInfo(btf.KindVar, 0), 1, btf.VarStatic,
		// [3] DECL_TAG tag on [2] itself, component -1.
		1, btfTypeInfo(btf.KindDeclTag, 0), 2, ^uint32(0),
	}
	return rawBTF(types, strs)
}

// probeBtfTypeTag reports whether BPF_BTF_LOAD accepts BTF_KIND_TYPE_TAG.
func probeBtfTypeTag(tokenFD int) bool {
	return probeBTFLoad(typeTagBTF(), tokenFD)
}

// typeTagBTF returns the BTF of the type tag probe: an int, a type tag
// named tag on it, and a pointer to the tag.
func typeTagBTF() []byte {
	const strs = "\x00tag\x00"
	types := []uint32{
		// [1] INT: signed, 32 bits, 4 bytes.
		0, btfTypeInfo(btf.KindInt, 0), 4, 1<<24 | 32,
		// [2] TYPE_TAG tag on [1].
		1, btfTypeInfo(btf.KindTypeTag, 0), 1,
		// [3] PTR to [2].
		0, btfTypeInfo(btf.KindPtr, 0), 2,
	}
	return rawBTF(types, strs)
}

// probeBtfEnum64 reports whether BPF_BTF_LOAD accepts BTF_KIND_ENUM64.
func probeBtfEnum64(tokenFD int) bool {
	return probeBTFLoad(enum64BTF(), tokenFD)
}

// enum64BTF returns the BTF of the enum64 probe: one ENUM64 named enum64,
// of 8 bytes and without values.
func enum64BTF() []byte {
	const strs = "\x00enum64\x00"
	types := []uint32{
		// [1] ENUM64 enum64: unsigned, 8 bytes, no values.
		1, btfTypeInfo(btf.KindEnum64, 0), 8,
	}
	return rawBTF(types, strs)
}

// probeBtfQmarkDatasec reports whether BPF_BTF_LOAD accepts a DATASEC
// whose name starts with '?'.
func probeBtfQmarkDatasec(tokenFD int) bool {
	return probeBTFLoad(qmarkDatasecBTF(), tokenFD)
}

// qmarkDatasecBTF returns the BTF of the '?' DATASEC probe: an int, a
// static variable x of it, and a DATASEC named ?.data that holds x.
func qmarkDatasecBTF() []byte {
	return varDatasecBTF("?.data")
}

// probeBtfDatasec reports whether BPF_BTF_LOAD accepts BTF_KIND_VAR and
// BTF_KIND_DATASEC.
func probeBtfDatasec(tokenFD int) bool {
	return probeBTFLoad(datasecBTF(), tokenFD)
}

// datasecBTF returns the BTF of the DATASEC probe: an int, a static
// variable x of it, and a DATASEC named .data that holds x.
func datasecBTF() []byte {
	return varDatasecBTF(".data")
}

// varDatasecBTF returns the BTF of the DATASEC probes: an int, a static
// variable x of it, and a 4-byte DATASEC named name that holds x.
func varDatasecBTF(name string) []byte {
	strs := "\x00x\x00" + name + "\x00"
	types := []uint32{
		// [1] INT: signed, 32 bits, 4 bytes.
		0, btfTypeInfo(btf.KindInt, 0), 4, 1<<24 | 32,
		// [2] VAR x of [1], static.
		1, btfTypeInfo(btf.KindVar, 0), 1, btf.VarStatic,
		// [3] DATASEC name: 4 bytes, one variable.
		3, btfTypeInfo(btf.KindDatasec, 1), 4,
		// [2] at offset 0, 4 bytes.
		2, 0, 4,
	}
	return rawBTF(types, strs)
}

// probeBtfFunc reports whether BPF_BTF_LOAD accepts BTF_KIND_FUNC and
// BTF_KIND_FUNC_PROTO.
func probeBtfFunc(tokenFD int) bool {
	return probeBTFLoad(funcBTF(btf.FuncStatic), tokenFD)
}

// probeBtfGlobalFunc reports whether BPF_BTF_LOAD accepts a FUNC with
// global linkage.
func probeBtfGlobalFunc(tokenFD int) bool {
	return probeBTFLoad(funcBTF(btf.FuncGlobal), tokenFD)
}

// funcBTF returns the BTF of the function probes: an int, the prototype
// void (int a) and the function x of it with linkage, static for the FUNC
// probe and global for the global function one.
func funcBTF(linkage uint32) []byte {
	const strs = "\x00int\x00x\x00a\x00"
	types := []uint32{
		// [1] INT int: signed, 32 bits, 4 bytes.
		1, btfTypeInfo(btf.KindInt, 0), 4, 1<<24 | 32,
		// [2] FUNC_PROTO void (int a).
		0, btfTypeInfo(btf.KindFuncProto, 1), 0,
		// a of [1].
		7, 1,
		// [3] FUNC x of [2].
		5, btfTypeInfo(btf.KindFunc, linkage), 2,
	}
	return rawBTF(types, strs)
}

// probeBtfLayout reports whether BPF_BTF_LOAD accepts a header with a
// layout section. A kernel without it rejects the nonzero header bytes past
// the fields it knows.
func probeBtfLayout(tokenFD int) bool {
	return probeBTFLoad(layoutBTF(), tokenFD)
}

// layoutBTF returns the BTF of the layout probe: a signed int named int,
// and a layout section with the entries of BTF_KIND_UNKN and BTF_KIND_INT
// between the types and the strings.
func layoutBTF() []byte {
	const strs = "\x00int\x00"
	types := []uint32{
		// [1] INT int: signed, 32 bits, 4 bytes.
		1, btfTypeInfo(btf.KindInt, 0), 4, 1<<24 | 32,
	}
	// struct btf_layout: info_sz, elem_sz and 16 bits of flags, for
	// UNKN, without payload, and INT, with one 4-byte word.
	layout := []byte{0, 0, 0, 0, 4, 0, 0, 0}
	return rawBTFLayout(types, layout, strs)
}

// probeBtfFloat reports whether BPF_BTF_LOAD accepts BTF_KIND_FLOAT.
func probeBtfFloat(tokenFD int) bool {
	return probeBTFLoad(floatBTF(), tokenFD)
}

// floatBTF returns the BTF of the float probe: one FLOAT named float, of 4
// bytes.
func floatBTF() []byte {
	const strs = "\x00float\x00"
	types := []uint32{
		// [1] FLOAT float: 4 bytes.
		1, btfTypeInfo(btf.KindFloat, 0), 4,
	}
	return rawBTF(types, strs)
}

// probeArgCtxTag reports whether the verifier treats a global function
// argument tagged arg:ctx as the program context. It loads a kprobe program
// that calls a global subprogram, which passes its tagged void * argument to
// bpf_get_func_ip, a helper that needs the context. A kernel without the tag
// rejects the program; one without BTF decl tags rejects the BTF.
func probeArgCtxTag(tokenFD int) bool {
	btfFD, err := sys.BtfLoad(argCtxTagBTF(), nil, 0, tokenFD)
	if err != nil {
		return false
	}
	defer unix.Close(btfFD)

	insns := make([]byte, 4*bpfInsnLength)
	for i, insn := range []bpfInsn{
		// The main program, FUNC a.
		{Code: bpfJMP | bpfCall, Src: bpfPseudoCall, Imm: 1},
		{Code: bpfJMP | bpfExit},
		// The global subprogram, FUNC b.
		{Code: bpfJMP | bpfCall, Imm: int32(BPF_FUNC_get_func_ip)},
		{Code: bpfJMP | bpfExit},
	} {
		encodeBpfInsn(insns[i*bpfInsnLength:], insn)
	}

	// One bpf_func_info per function: its first instruction and FUNC.
	var funcInfo []byte
	for _, rec := range [][2]uint32{{0, 4}, {2, 6}} {
		funcInfo = binary.NativeEndian.AppendUint32(funcInfo, rec[0])
		funcInfo = binary.NativeEndian.AppendUint32(funcInfo, rec[1])
	}

	attr := &sys.ProgLoadAttr{
		ProgType:        uint32(BPF_PROG_TYPE_KPROBE),
		InsnCnt:         4,
		ProgBtfFD:       uint32(btfFD),
		FuncInfoRecSize: btf.FuncInfoMinSize,
		FuncInfoCnt:     2,
	}
	attr.SetProgName("det_arg_ctx")
	setProgToken(attr, tokenFD)
	fd, err := sys.ProgLoad(attr, insns, []byte("GPL\x00"), nil, funcInfo, nil, nil)
	if err != nil {
		return false
	}
	unix.Close(fd)
	return true
}

// argCtxTagBTF returns the BTF of the arg:ctx probe: the main program
// int a(void *a) and the global subprogram int b(void *b), whose argument
// carries the arg:ctx decl tag.
func argCtxTagBTF() []byte {
	const strs = "\x00a\x00b\x00arg:ctx\x00\x00"
	types := []uint32{
		// [1] INT a: signed, 32 bits, 4 bytes.
		1, btfTypeInfo(btf.KindInt, 0), 4, 1<<24 | 32,
		// [2] PTR to void.
		0, btfTypeInfo(btf.KindPtr, 0), 0,
		// [3] FUNC_PROTO int(void *a).
		0, btfTypeInfo(btf.KindFuncProto, 1), 1, 1, 2,
		// [4] FUNC a, global, the main program.
		1, btfTypeInfo(btf.KindFunc, btf.FuncGlobal), 3,
		// [5] FUNC_PROTO int(void *b __arg_ctx).
		0, btfTypeInfo(btf.KindFuncProto, 1), 1, 3, 2,
		// [6] FUNC b, global, the subprogram.
		3, btfTypeInfo(btf.KindFunc, btf.FuncGlobal), 5,
		// [7] DECL_TAG arg:ctx on parameter 0 of [6].
		5, btfTypeInfo(btf.KindDeclTag, 0), 6, 0,
	}
	return rawBTF(types, strs)
}

// btfTypeInfo returns the info word of a BTF type of kind with vlen, which
// for a FUNC is its linkage, as libbpf's BTF_INFO_ENC builds it: the kind in
// bits 24 to 30 and the vlen in bits 0 to 23.
func btfTypeInfo(kind btf.Kind, vlen uint32) uint32 {
	return (uint32(kind)&0x7f)<<24 | vlen&0xffffff
}

// rawBTFHdrLen is the size of struct btf_header, with the layout section
// fields that only the layout probe sets.
const rawBTFHdrLen = 32

// rawBTF builds a BTF blob from the type words and the string table, with
// the types right after the header and the strings after the types.
func rawBTF(types []uint32, strs string) []byte {
	return rawBTFLayout(types, nil, strs)
}

// rawBTFLayout builds a BTF blob from the type words, the layout section
// and the string table, in that order right after the header, as
// libbpf__load_raw_btf_hdr lays them out. Without a layout section the
// layout fields stay zero.
func rawBTFLayout(types []uint32, layout []byte, strs string) []byte {
	typeLen := uint32(4 * len(types))
	layoutLen := uint32(len(layout))
	buf := make([]byte, rawBTFHdrLen, rawBTFHdrLen+int(typeLen)+len(layout)+len(strs))
	binary.NativeEndian.PutUint16(buf[0:], 0xeb9f)
	buf[2] = 1
	binary.NativeEndian.PutUint32(buf[4:], rawBTFHdrLen)
	binary.NativeEndian.PutUint32(buf[12:], typeLen)
	binary.NativeEndian.PutUint32(buf[16:], typeLen+layoutLen)
	binary.NativeEndian.PutUint32(buf[20:], uint32(len(strs)))
	if layoutLen != 0 {
		binary.NativeEndian.PutUint32(buf[24:], typeLen)
		binary.NativeEndian.PutUint32(buf[28:], layoutLen)
	}
	for _, word := range types {
		buf = binary.NativeEndian.AppendUint32(buf, word)
	}
	buf = append(buf, layout...)
	return append(buf, strs...)
}
