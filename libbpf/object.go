// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: bpf_object__open_file, bpf_object__open_mem, bpf_object__close, bpf_object__name, bpf_object__next_map, bpf_object__next_program, bpf_object__find_map_by_name, bpf_object__find_program_by_name, bpf_object_open, bpf_object__new, bpf_object__init_kversion, bpf_object__init_maps, bpf_object_init_progs, bpf_object_fixup_btf

package libbpf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	"github.com/gobpfgo/gobpfgo/internal/elf"
	"golang.org/x/sys/unix"
)

// BpfObject is an opened BPF object. It owns the parsed ELF and BTF data and
// the map and program lists. Opening does not touch the kernel; the load step
// adds the descriptors.
type BpfObject struct {
	name     string
	path     string
	maps     []*BpfMap
	programs []*BpfProgram
	btf      *btf.Spec
	elf      *elf.Object
	license  string
	btfFD    int
	closed   bool

	// state is where the object is in its lifetime, as objState
	// describes. loadFailed is set when the prepare or the load failed,
	// which leaves the object loaded with its descriptors closed.
	state      objState
	loadFailed bool

	// hasManualProgs is set by the prepare when a program is MANUAL. The
	// load then keeps the kernel BTFs and the kfunc descriptor array for
	// BpfProgramLoad, and BpfObjectClose releases them.
	hasManualProgs bool

	// logBuf, logSize and logLevel are BpfObjectOpenOpts.KernelLogBuf,
	// KernelLogSize and KernelLogLevel: the buffer of every BTF and
	// program load that asks for a log, unless the program has its own,
	// and the level the BTF load and, from the open on, every program
	// start with.
	logBuf   []byte
	logSize  uintptr
	logLevel uint32

	// kernVersion is the kern_version every BPF_PROG_LOAD of the object
	// sends: the running kernel's KERNEL_VERSION code at open, or the
	// object's "version" section when it has one. Kernels since 5.0 ignore
	// it.
	kernVersion uint32

	// textShndx is the .text section index, or 0 without one. The programs
	// in it are subprograms, which the public iteration skips and the load
	// appends to the programs that call them. programs is sorted by section
	// and offset.
	textShndx int

	// externs are the extern variables, sorted as the loader resolves them.
	// kconfigMap holds the .kconfig externs' values, and kconfig is the
	// caller's extra config text from BpfObjectOpenOpts.Kconfig.
	externs    []externDesc
	kconfigMap *BpfMap
	kconfig    *string

	// btfCustomPath is the caller's BtfCustomPath: the file the load parses
	// as the CO-RE relocation target instead of the running kernel's BTF.
	btfCustomPath *string

	// tokenPath is the BPF filesystem the prepare derives a BPF token
	// from, as openTokenPath gives it at open: nil for the default attempt
	// at /sys/fs/bpf, empty for none. tokenFD is the token, 0 without
	// one, which every map, program and BTF load of the object sends, and
	// featCache the feature results probed with it, nil without one, as
	// kernelSupports describes. BpfObjectClose closes the token.
	tokenPath *string
	tokenFD   int
	featCache *featureCache

	// btfVmlinux and btfModules are the kernel BTFs the typed .ksyms
	// externs resolve against, and fdArray the module BTF descriptors that
	// kfunc calls name by index, slot 0 standing for vmlinux. They live
	// only during BpfObjectLoad, or until BpfObjectClose when the object
	// has a MANUAL program.
	btfVmlinux       *btf.Spec
	btfModules       []moduleBTF
	btfModulesLoaded bool
	fdArray          []int32

	// btfModuleAllowlist is the caller's BtfModuleAllowlist, copied at
	// open with nil kept nil and empty kept empty: the modules whose BTF
	// the load may read, as btfModAllowed describes.
	btfModuleAllowlist []string

	// usdtMan is the USDT spec ID state, created by the first
	// BpfProgramAttachUsdt; usdtManErr is the error of that creation, which
	// later attaches return as well.
	usdtMan    *usdtManager
	usdtManErr error

	// funcPtrs are the pointers to .text functions in the read-only data
	// sections, sorted by section and offset; each read-only data map
	// holds the slice of its section. funcPtrMaps are the per-program
	// copies of those maps that the load creates for programs with callx.
	// They are not object maps and are closed with the object.
	funcPtrs    []funcPtr
	funcPtrMaps []funcPtrMap

	// arenaMap is the object's ARENA map, the only one its .maps section
	// may declare, or nil. arenaLayout holds the ELF indexes of the
	// .addr_space.1 and .bss.addr_space.1 sections that hold the global
	// __arena variables, 0 for a missing one, and where the second starts
	// in the image. arenaData is that image, the first section's bytes and
	// the second's zeros, the arena map's initial value until the load
	// copies it into the mapped arena and drops it; arenaDataSz stays the
	// image's size. arenaDataOff is where the load places the variables in
	// the arena, as layoutArena describes.
	arenaMap     *BpfMap
	arenaLayout  arenaLayout
	arenaData    []byte
	arenaDataSz  int
	arenaDataOff int
}

// objState is where an object is in its lifetime. An object opens as
// objOpen; BpfObjectPrepare, or the BpfObjectLoad that prepares it, makes
// it objPrepared when its maps are created and its programs relocated, and
// BpfObjectLoad makes it objLoaded, whether the load succeeds or not, and
// so does a failed prepare. The state is set before the work it names, so
// the maps count as created while the prepare creates them.
type objState int

const (
	objOpen objState = iota
	objPrepared
	objLoaded
)

// BpfObjectOpenOpts controls how an object is opened. Zero is the default.
//
// Only Sz, ObjectName and the fields used by the current open path take
// effect. The remaining fields are accepted so a caller can share one options
// value with the loader as it is ported.
type BpfObjectOpenOpts struct {
	// Sz is the layout size for forward compatibility. Set it with
	// NewBpfObjectOpenOpts; zero means the current layout.
	Sz uintptr

	// ObjectName overrides the object name. When nil, the name comes from
	// the file basename up to the first dot.
	ObjectName *string
	// RelaxedMaps makes the open ignore the members of a .maps map
	// definition it does not know, as libbpf's relaxed_maps does. Without
	// it the open is strict and refuses an unknown member with ENOTSUP and
	// libbpf's "map '<name>': unknown field '<member>'." message, in an
	// inner map's definition too.
	RelaxedMaps bool
	// PinRootPath is the directory under which a map whose definition
	// asks for LIBBPF_PIN_BY_NAME gets its pin path at open: PinRootPath,
	// a slash and the map name, with nothing cleaned or replaced. When it
	// is nil the directory is /sys/fs/bpf. BpfObjectLoad takes the map
	// pinned at that path, or pins the map it creates there. A pin path
	// of PATH_MAX bytes or more fails the open with ENAMETOOLONG.
	PinRootPath *string

	// Kconfig is extra kernel config text for the CONFIG_ externs of the
	// .kconfig section, in the /boot/config format: one CONFIG_NAME=value
	// per line, where the value is y, n or m, a quoted string or an
	// integer. The load step reads it before the system config, and an
	// extern takes the first value it sees. When it sets every CONFIG_
	// extern, the system config is not read. The text is copied at open.
	Kconfig *string
	// BtfCustomPath names a BTF file, raw or an ELF object with a .BTF
	// section, that BpfObjectLoad parses as the target of the object's
	// CO-RE relocations instead of the running kernel's vmlinux and module
	// BTFs. Typed .ksyms externs, attach targets and struct_ops maps still
	// resolve against the running kernel. The open only checks that the
	// path is shorter than PATH_MAX, or fails with ENAMETOOLONG; the load
	// reads the file only when the object has CO-RE relocations, and a
	// missing or malformed file then fails the load with the errno
	// BtfParse returns. The path is copied at open.
	BtfCustomPath *string

	// KernelLogBuf receives the kernel's log of the object's BTF load and
	// of each program load that asks for one, unless
	// BpfProgramSetLogBuf gave the program its own buffer. The kernel
	// gets its first KernelLogSize bytes, and each load overwrites what
	// the previous one wrote. A buffer of size 0 counts as none. The
	// slice is kept, not copied.
	KernelLogBuf []byte
	// KernelLogSize is how much of KernelLogBuf the kernel may write. A
	// size without a buffer, past the buffer's length or above
	// math.MaxUint32 fails the open with EINVAL.
	KernelLogSize uintptr
	// KernelLogLevel is the level the object's BTF load asks for, 1 for
	// any nonzero value, and the level every program starts with, which
	// BpfProgramSetLogLevel changes. A load at level 0 asks for no log,
	// and when it fails it is tried again at level 1 with a buffer,
	// so its error carries the log; a load at a nonzero level writes the
	// log from the first attempt on, also when it succeeds. The kernel
	// fails a load whose log does not fit with ENOSPC, even one it
	// verified: a caller's buffer must be large enough, and a buffer of
	// the load's own starts at 16 MiB and doubles until the log fits.
	KernelLogLevel uint32

	// BpfTokenPath is the BPF filesystem mount BpfObjectPrepare derives a
	// BPF token from, which lets the loads of an unprivileged process in a
	// user namespace do what the mount delegates to it. When it is nil,
	// the LIBBPF_BPF_TOKEN_PATH environment variable, read at open, is used
	// if it is set; an empty value of either turns the token off. The open
	// copies the path and fails with ENAMETOOLONG for one of PATH_MAX bytes
	// or more.
	//
	// The prepare opens the path as a directory and asks the kernel for a
	// token, before any other bpf() call of the object. A path the caller
	// set fails the prepare when either step fails, with the errno and
	// libbpf's message in the error's Log. Without a path, from the option
	// or the environment, the prepare tries /sys/fs/bpf and goes on without
	// a token when that fails, as it does on a kernel before Linux 6.9,
	// which does not know the command, and in the initial user namespace,
	// where the kernel refuses tokens.
	//
	// With a token, every map, program and BTF load of the object, the
	// object's feature probes included, sends it with BPF_F_TOKEN_FD, and
	// the probes run again with it rather than reuse the process's answers;
	// the prepare then also skips its RLIMIT_MEMLOCK step, though each load
	// still raises the limit where the kernel needs it. BpfObjectTokenFD
	// returns the token, which lives until BpfObjectClose, also after a
	// failed prepare or load.
	BpfTokenPath *string

	// BtfModuleAllowlist names the kernel modules whose BTF the load may
	// read, as libbpf's btf_module_allowlist does, wherever it looks at
	// module BTF: the CO-RE relocation targets, the attach targets of
	// tracing and LSM programs, the typed .ksyms externs and kernel
	// function calls, and the struct_ops types. When it is nil, the
	// default, every module's BTF is read. An empty slice that is not nil
	// allows none, so only vmlinux is consulted, and any other slice allows
	// exactly the modules it names, matched against the module name in
	// full. The open copies it, keeping nil and empty apart, so a later
	// change to the caller's slice does not affect the load. As in libbpf,
	// an empty name or a repeated name fails the open with EINVAL.
	// BtfCustomPath, when set, replaces the CO-RE targets, module BTF
	// included, whatever the list holds.
	BtfModuleAllowlist []string
}

var bpfObjectOpenOptsSize = reflect.TypeOf(BpfObjectOpenOpts{}).Size()

// NewBpfObjectOpenOpts returns options with Sz set to the current layout.
func NewBpfObjectOpenOpts() *BpfObjectOpenOpts {
	return &BpfObjectOpenOpts{Sz: bpfObjectOpenOptsSize}
}

// BpfObjectOpenFile reads a BPF ELF object from path and returns it with its
// maps and programs described. It parses the ELF sections, the BTF types and
// the BTF-defined map definitions; it does not load anything into the kernel.
// Each map holds one placeholder descriptor from the open on, a memfd that
// BpfObjectLoad later replaces with the kernel map on the same number, and
// so does the inner map of an array or hash of maps, which BpfMapInnerMap
// returns, so the open fails with memfd_create's errno, such as EMFILE,
// when the process runs out of descriptors.
//
// The object name is the file basename up to the first dot, unless
// opts.ObjectName overrides it. opts may be nil. The caller must call
// BpfObjectClose when done.
//
// The current parser requires a 64-bit BPF ELF object with BTF-defined
// maps. A malformed object returns an *Error with EINVAL, but for a .BTF or
// .BTF.ext section that is not SHT_PROGBITS and a relocation section whose
// entries are not 16 bytes or whose target index is at or past the section
// count, which are LIBBPF_ERRNO__FORMAT (4001), and a legacy "maps"
// section, which is EOPNOTSUPP with libbpf's message, as in libbpf.
//
// The object BTF is optional unless the object has a .maps section or a
// struct_ops section, with or without a leading '?'. Such an object without
// a .BTF section fails with ENOENT, and one whose .BTF or .BTF.ext does not
// parse fails with the parse's errno, usually EINVAL; the error's Log holds
// libbpf's messages, one per line, ending with "BTF is required, but is
// missing or corrupted.", and nothing is printed. Any other object opens
// without BTF in those cases, printing libbpf's warning through
// LibbpfSetPrint's function for a .BTF that does not parse: BpfObjectBTF
// returns nil, the global data maps have no BTF types and are not
// mmapable, an extern symbol fails the open with ESRCH, and the load sends
// no BTF. A .BTF.ext that does not parse is dropped with libbpf's warning,
// so the object keeps its BTF and its programs load without function, line
// or CO-RE records.
//
// A map definition's members are read in their order, and the first
// refusal ends the open. A member the parser does not know is ENOTSUP,
// unless BpfObjectOpenOpts.RelaxedMaps is set. A map definition without a
// type is EINVAL, and so is a key_size or value_size member, or a key or value
// type, whose size differs from the one an earlier member gave; a values
// member, which only an array or hash of maps or a program array may
// have, as its last member, is EINVAL in the wrong place or of the wrong
// type and ENOTSUP (EOPNOTSUPP) in another type of map or in an inner
// map's definition; a pinning member other than LIBBPF_PIN_NONE or
// LIBBPF_PIN_BY_NAME, or in an inner map's definition, and a numa_node or
// map_extra member of the wrong shape, are EINVAL; these refusals carry
// libbpf's message. A map whose definition asks for LIBBPF_PIN_BY_NAME gets
// its pin path, as BpfObjectOpenOpts.PinRootPath describes.
//
// A values member may initialize slots of its map, as
// .values = { [0] = &inner } does; the open reads the initializers from
// the relocations of the .maps section, and BpfObjectLoad writes them. A
// map of maps' initializer must name a map of the .maps section, which is
// LIBBPF_ERRNO__RELOC (4005) otherwise, and a hash of maps with one must
// have a 4-byte key, which is EINVAL otherwise. A program array's
// initializer must name an entry-point program: a program whose section or
// offset is not the symbol's is LIBBPF_ERRNO__RELOC. A name that is no map,
// or no entry-point program, such as a .text subprogram, is ESRCH. An
// initializer outside the definition's last member, which must be values,
// or not on an 8-byte slot of it, is EINVAL. These refusals carry libbpf's
// message where libbpf prints one.
//
// Global __arena variables, which clang puts in the .addr_space.1 section,
// become the initial value of the object's ARENA map. The .maps section may
// declare only one ARENA map, and a second fails the open with EINVAL; such
// variables without an ARENA map fail it with ENOENT, and in an object
// without a .maps section the first reference to one fails it with
// LIBBPF_ERRNO__RELOC (4005).
func BpfObjectOpenFile(path string, opts *BpfObjectOpenOpts) (*BpfObject, error) {
	if path == "" {
		return nil, &Error{Op: "bpf_object__open_file", Errno: unix.EINVAL}
	}
	tokenPath, err := validateOpenOpts(opts)
	if err != nil {
		return nil, err
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, &Error{
			Op:    "bpf_object__open_file",
			Path:  path,
			Errno: errnoFromError(err),
			Log:   err.Error(),
		}
	}

	name := objectNameFromPath(path)
	if opts != nil && opts.ObjectName != nil {
		name = *opts.ObjectName
	}
	return openBytes(path, data, name, opts, tokenPath)
}

// BpfObjectOpenMem parses a BPF ELF object from data. The object name is
// "mem" unless opts.ObjectName is set. The caller must call BpfObjectClose.
// Each map holds a placeholder descriptor, and the object BTF and the errors
// are those of BpfObjectOpenFile.
//
// libbpf uses a pointer-based default name for memory buffers; gobpfgo uses
// a stable name so diagnostics and pin paths are reproducible.
func BpfObjectOpenMem(data []byte, opts *BpfObjectOpenOpts) (*BpfObject, error) {
	if len(data) == 0 {
		return nil, &Error{Op: "bpf_object__open_mem", Errno: unix.EINVAL}
	}
	tokenPath, err := validateOpenOpts(opts)
	if err != nil {
		return nil, err
	}

	name := "mem"
	if opts != nil && opts.ObjectName != nil {
		name = *opts.ObjectName
	}
	return openBytes("", data, name, opts, tokenPath)
}

// validateOpenOpts rejects, before the object is read and in libbpf's
// order, an options value whose Sz does not match the current layout and a
// KernelLogSize without a KernelLogBuf, above math.MaxUint32 or past the
// buffer, with EINVAL, and then a token path, as openTokenPath gives it,
// and a BtfCustomPath of PATH_MAX bytes or more with ENAMETOOLONG. A nil or
// zero-Sz value is accepted; nil options still take the token path from
// the environment. It returns the token path, which the open keeps.
func validateOpenOpts(opts *BpfObjectOpenOpts) (*string, error) {
	if opts != nil {
		if opts.Sz != 0 && opts.Sz != bpfObjectOpenOptsSize {
			return nil, &Error{Op: "bpf_object__open", Errno: unix.EINVAL}
		}
		if opts.KernelLogSize > math.MaxUint32 || (opts.KernelLogSize != 0 && opts.KernelLogBuf == nil) ||
			opts.KernelLogSize > uintptr(len(opts.KernelLogBuf)) {
			return nil, &Error{Op: "bpf_object__open", Errno: unix.EINVAL, Log: "invalid kernel log buffer or size"}
		}
		seen := make(map[string]struct{}, len(opts.BtfModuleAllowlist))
		for _, name := range opts.BtfModuleAllowlist {
			if name == "" {
				return nil, &Error{Op: "bpf_object__open", Errno: unix.EINVAL}
			}
			if _, dup := seen[name]; dup {
				return nil, &Error{Op: "bpf_object__open", Errno: unix.EINVAL}
			}
			seen[name] = struct{}{}
		}
	}
	tokenPath := openTokenPath(opts)
	if tokenPath != nil && len(*tokenPath) >= unix.PathMax {
		return nil, &Error{Op: "bpf_object__open", Errno: unix.ENAMETOOLONG}
	}
	if opts != nil && opts.BtfCustomPath != nil && len(*opts.BtfCustomPath) >= unix.PathMax {
		return nil, &Error{Op: "bpf_object__open", Errno: unix.ENAMETOOLONG}
	}
	return tokenPath, nil
}

// openBytes parses data and builds the object for the file and memory paths.
// opts may be nil; tokenPath is the token path validateOpenOpts returned.
//
// The object BTF is optional unless the object needs it, as initObjectBTF
// describes. Without it the object has no BTF fixups and no .maps maps, an
// extern symbol fails the open with ESRCH, and the global data maps have no
// BTF value type and are not mmapable.
func openBytes(path string, data []byte, name string, opts *BpfObjectOpenOpts, tokenPath *string) (*BpfObject, error) {
	e, err := elf.OpenBytes(data)
	if err != nil {
		return nil, openError(path, err)
	}
	if e.Machine != elf.EM_BPF {
		return nil, openError(path, fmt.Errorf("machine %v is not EM_BPF", e.Machine))
	}
	if err := walkObjectSections(e); err != nil {
		return nil, withPath(err, path)
	}
	spec, err := initObjectBTF(e)
	if err != nil {
		return nil, withPath(err, path)
	}
	externs, err := collectExterns(e, spec)
	if err != nil {
		return nil, withPath(err, path)
	}
	if err := fixupObjectBTF(e, spec); err != nil {
		return nil, openError(path, err)
	}
	maps, err := parseMaps(spec, sectionIndexByName(e, mapsSec), openPinRootPath(opts), openStrictMaps(opts))
	if err != nil {
		return nil, withPath(err, path)
	}
	arenaMap, arenaLayout, err := initArena(e, maps)
	if err != nil {
		return nil, withPath(err, path)
	}
	maps = append(maps, initGlobalDataMaps(e, spec, name)...)
	kconfigMap := initKconfigMap(spec, name, externs, symtabIndex(e))
	if kconfigMap != nil {
		maps = append(maps, kconfigMap)
	}
	stOpsMaps, err := initStructOpsMaps(e, spec)
	if err != nil {
		return nil, withPath(err, path)
	}
	maps = append(maps, stOpsMaps...)
	if err := createMapPlaceholders(maps); err != nil {
		return nil, withPath(err, path)
	}

	obj := &BpfObject{
		name:        name,
		path:        path,
		maps:        maps,
		btf:         spec,
		elf:         e,
		license:     e.License,
		btfFD:       -1,
		externs:     externs,
		kconfigMap:  kconfigMap,
		arenaMap:    arenaMap,
		arenaLayout: arenaLayout,
		arenaData:   arenaLayout.image,
		arenaDataSz: len(arenaLayout.image),
	}
	for _, m := range maps {
		m.obj = obj
	}
	obj.tokenPath = tokenPath
	setOpenOpts(obj, opts)
	if err := initObjectPrograms(obj, stOpsMaps); err != nil {
		BpfObjectClose(obj)
		return nil, withPath(err, path)
	}
	return obj, nil
}

// initObjectPrograms collects the programs of obj, each with the object's
// kernel log level, gives them what their sections' definitions give, as
// initProgs describes, and then collects their relocations, the function
// pointers in its read-only data, which go to their data maps, the
// programs its struct_ops maps stOpsMaps refer to, and the slots the
// values members of its .maps definitions initialize, as collectMapRelos
// describes. The kernel version the programs are loaded with is read
// first. A reference to a global __arena variable in an object without an
// ARENA map fails, as checkArenaRelos describes. On failure the caller
// closes the object, which also closes the module BTFs a ProgSetupFn's
// BpfProgramSetAttachTarget opened, so a program the callback kept is
// refused by the setters and the loads.
func initObjectPrograms(obj *BpfObject, stOpsMaps []*BpfMap) error {
	e := obj.elf
	programs, textShndx, err := parsePrograms(e)
	if err != nil {
		return err
	}
	kernVersion, err := objectKernVersion(e, getKernelVersion())
	if err != nil {
		return err
	}
	obj.programs = programs
	obj.textShndx = textShndx
	obj.kernVersion = kernVersion
	for _, p := range programs {
		p.obj = obj
		p.logLevel = obj.logLevel
	}
	if err := initProgs(obj); err != nil {
		return err
	}
	if err := collectProgramRelos(e, programs); err != nil {
		return err
	}

	if (obj.arenaLayout.shndx != 0 || obj.arenaLayout.bssShndx != 0) && obj.arenaMap == nil {
		if err := checkArenaRelos(e, programs, obj.arenaLayout); err != nil {
			return err
		}
	}
	funcPtrs, err := collectFuncPtrs(e, textShndx)
	if err != nil {
		return openError("", err)
	}
	assignFuncPtrs(obj.maps, funcPtrs)
	if err := collectStOpsRelos(e, obj.btf, stOpsMaps, programs); err != nil {
		return err
	}
	if err := collectMapRelos(obj); err != nil {
		return err
	}
	obj.funcPtrs = funcPtrs
	return nil
}

// openPinRootPath returns the PinRootPath of opts, which may be nil.
func openPinRootPath(opts *BpfObjectOpenOpts) *string {
	if opts == nil {
		return nil
	}
	return opts.PinRootPath
}

// openStrictMaps reports whether the open refuses the map definition
// members it does not know: unless opts, which may be nil, sets
// RelaxedMaps.
func openStrictMaps(opts *BpfObjectOpenOpts) bool {
	return opts == nil || !opts.RelaxedMaps
}

// sectionIndexByName returns the index of the first section of e named name,
// or 0 when e has none.
func sectionIndexByName(e *elf.Object, name string) int {
	for _, sec := range e.Sections {
		if sec.Name == name {
			return sec.Index
		}
	}
	return 0
}

// setOpenOpts copies the options of opts that the load reads into obj: the
// Kconfig text, the BtfCustomPath, whose file the load reads, the
// BtfModuleAllowlist, with nil kept nil and empty kept empty, and the
// kernel log buffer and level; initObjectPrograms gives every program that
// level.
func setOpenOpts(obj *BpfObject, opts *BpfObjectOpenOpts) {
	if opts == nil {
		return
	}
	obj.logBuf, obj.logSize, obj.logLevel = opts.KernelLogBuf, opts.KernelLogSize, opts.KernelLogLevel
	if opts.BtfCustomPath != nil {
		path := *opts.BtfCustomPath
		obj.btfCustomPath = &path
	}
	if opts.Kconfig != nil {
		kconfig := *opts.Kconfig
		obj.kconfig = &kconfig
	}
	if opts.BtfModuleAllowlist != nil {
		obj.btfModuleAllowlist = append(make([]string, 0, len(opts.BtfModuleAllowlist)), opts.BtfModuleAllowlist...)
	}
}

// objectKernVersion returns the kernel version the programs of e are loaded
// with: running, the running kernel's KERNEL_VERSION code, unless e has a
// section named "version", whose 4-byte value in host byte order replaces
// it. A "version" section of any other size, or without data, is
// LIBBPF_ERRNO__FORMAT. With several such sections the last one wins.
func objectKernVersion(e *elf.Object, running uint32) (uint32, error) {
	version := running
	for _, sec := range e.Sections {
		if sec.Name != "version" {
			continue
		}
		if len(sec.Data) != 4 {
			return 0, kverError()
		}
		version = binary.NativeEndian.Uint32(sec.Data)
	}
	return version, nil
}

// withPath sets the object path on an open error that is already an *Error.
func withPath(err error, path string) error {
	var e *Error
	if errors.As(err, &e) {
		e.Path = path
		return e
	}
	return openError(path, err)
}

// openError wraps a parse failure in the public Error type. The current parser
// reports malformed objects as EINVAL with the parser reason in Log.
func openError(path string, err error) error {
	return &Error{
		Op:    "bpf_object__open",
		Path:  path,
		Errno: unix.EINVAL,
		Log:   err.Error(),
	}
}

// fixupObjectBTF fills in what the compiler leaves out of the DATASECs: the
// section sizes and the global variable offsets from the ELF. Global variables
// with hidden or internal visibility become static, and each DATASEC's
// variables are sorted by offset. An object without BTF has nothing to fix.
func fixupObjectBTF(e *elf.Object, spec *btf.Spec) error {
	if spec == nil {
		return nil
	}
	syms := varSymbols(e)
	if err := spec.FixupDatasecSizes(sectionSizes(e)); err != nil {
		return err
	}
	if err := spec.FixupDatasecOffsets(variableOffsets(syms)); err != nil {
		return err
	}
	if err := spec.FixupDatasecHiddenVars(hiddenVariables(syms)); err != nil {
		return err
	}
	return spec.SortDatasecVars()
}

// sectionSizes maps ELF section names to their sizes for the BTF DATASEC
// fixup.
func sectionSizes(e *elf.Object) map[string]uint32 {
	sizes := make(map[string]uint32, len(e.Sections))
	for _, s := range e.Sections {
		sizes[s.Name] = uint32(s.Size)
	}
	return sizes
}

// variableOffsets maps the global and weak object symbol names to their
// offsets in the object, for the BTF DATASEC fixup.
func variableOffsets(syms map[string]elf.Symbol) map[string]uint32 {
	offsets := make(map[string]uint32, len(syms))
	for name, sym := range syms {
		offsets[name] = uint32(sym.Value)
	}
	return offsets
}

// parseMaps turns the .maps BTF data section into map specs. Each variable's
// struct members encode the map type, sizes and key and value types, read
// as fillMapDef describes, strictly or not. A ring buffer or user ring
// buffer map, and such an inner map of a map-in-map, gets its max_entries
// rounded as adjustRingbufSz describes. A map whose definition asks for
// LIBBPF_PIN_BY_NAME gets its pin path under pinRootPath, as
// buildMapPinPath describes. Each map starts without an inner map
// descriptor, which BpfMapSetInnerMapFD sets, and records where its
// definition is: mapsShndx, the index of the .maps ELF section, and its
// variable's index and offset in the DATASEC, where the open looks for the
// slots its values member initializes. A nil spec, an object without BTF,
// has no maps here: the open refuses such an object with a .maps section.
func parseMaps(spec *btf.Spec, mapsShndx int, pinRootPath *string, strict bool) ([]*BpfMap, error) {
	if spec == nil {
		return nil, nil
	}
	ds := spec.Find(mapsSec, btf.KindDatasec)
	if ds == nil {
		return nil, nil
	}

	var maps []*BpfMap
	for i, vs := range ds.DataSec {
		v, err := spec.TypeByID(vs.Type)
		if err != nil {
			return nil, err
		}
		if v.Kind != btf.KindVar {
			return nil, fmt.Errorf(".maps entry %d has kind %v, want var", vs.Type, v.Kind)
		}

		st, err := spec.TypeByID(v.SizeOrType)
		if err != nil {
			return nil, err
		}
		if st.Kind != btf.KindStruct {
			return nil, fmt.Errorf("map %s has kind %v, want struct", v.Name, st.Kind)
		}

		m := &BpfMap{
			name:       v.Name,
			symbolName: v.Name,
			autocreate: true,
			fd:         -1,
			innerMapFD: -1,
			secIdx:     mapsShndx,
			secOffset:  vs.Offset,
			btfVarIdx:  i,
		}
		if err := fillMapDef(spec, st, m, strict); err != nil {
			return nil, fmt.Errorf("map %s: %w", v.Name, err)
		}
		// The open rounds a ring buffer's size; the linker compares the
		// sizes as declared, so fillMapDef, which it shares, does not.
		adjustMapRingbufSz(m)
		if m.pinning == libbpfPinByName {
			if err := buildMapPinPath(m, pinRootPath); err != nil {
				return nil, err
			}
		}
		if m.innerMap != nil {
			adjustMapRingbufSz(m.innerMap)
		}
		maps = append(maps, m)
	}
	return maps, nil
}

// adjustMapRingbufSz rounds the max_entries of a ring buffer or user ring
// buffer map m as adjustRingbufSz describes, and leaves other maps alone.
func adjustMapRingbufSz(m *BpfMap) {
	if mapIsRingbuf(m.mapType) {
		m.maxEntries = adjustRingbufSz(m.maxEntries, uint32(unix.Getpagesize()))
	}
}

// fillMapDef reads the BTF map definition st of m, whose name its errors
// carry, as parseBtfMapDef describes. strict refuses the members it does
// not know, as libbpf's open does unless relaxed_maps is set and its
// linker always does.
func fillMapDef(spec *btf.Spec, st *btf.Type, m *BpfMap, strict bool) error {
	return parseBtfMapDef(spec, st, m, strict, false)
}

// parseBtfMapDef reads the map definition st into m, one member at a time
// in member order, as libbpf's parse_btf_map_def does: type, max_entries,
// map_flags, numa_node, key_size, key, value_size, value, values, pinning
// and map_extra. key and value give the BTF type ids and the sizes of the
// types they point to; key_size and value_size give sizes, which must not
// differ from a size an earlier member gave. The values member of a
// map-in-map or program array, which parseMapValues reads, must be the
// last. A map-in-map's inner map definition becomes m.innerMap. A member
// the definition leaves out stays 0, and a definition without a type, or
// with type 0, is EINVAL. pinning must be LIBBPF_PIN_NONE or
// LIBBPF_PIN_BY_NAME. A member with another name is ENOTSUP when strict is
// set, and is ignored otherwise.
//
// isInner is set for the definition of a map-in-map's inner map, which may
// not have a values member of its own or be pinned; it is parsed with the
// same strict flag. Each refusal is an *Error with libbpf's errno and
// message.
func parseBtfMapDef(spec *btf.Spec, st *btf.Type, m *BpfMap, strict, isInner bool) error {
	for i, member := range st.Members {
		var err error
		switch member.Name {
		case "type":
			var v uint32
			if v, err = getMapFieldInt(spec, m.name, member); err == nil {
				m.mapType = BpfMapType(v)
			}
		case "max_entries":
			err = setMapFieldInt(spec, m.name, member, &m.maxEntries)
		case "map_flags":
			err = setMapFieldInt(spec, m.name, member, &m.mapFlags)
		case "numa_node":
			err = setMapFieldInt(spec, m.name, member, &m.numaNode)
		case "key_size":
			err = parseMapSizeMember(spec, m.name, member, "key", &m.keySize)
		case "key":
			err = parseMapTypeMember(spec, m.name, member, "key", &m.keySize, &m.btfKeyTypeID)
		case "value_size":
			err = parseMapSizeMember(spec, m.name, member, "value", &m.valueSize)
		case "value":
			err = parseMapTypeMember(spec, m.name, member, "value", &m.valueSize, &m.btfValueTypeID)
		case "values":
			err = parseMapValues(spec, st, i, m, strict, isInner)
		case "pinning":
			err = parseMapPinning(spec, member, m, isInner)
		case "map_extra":
			var v uint64
			if v, err = getMapFieldLong(spec, m.name, member); err == nil {
				m.mapExtra = v
			}
		default:
			if strict {
				err = mapDefError(unix.ENOTSUP, "map '%s': unknown field '%s'.", m.name, member.Name)
			}
		}
		if err != nil {
			return err
		}
	}

	if m.mapType == BPF_MAP_TYPE_UNSPEC {
		return mapDefError(unix.EINVAL, "map '%s': map type isn't specified.", m.name)
	}
	return nil
}

// setMapFieldInt reads the integer member of the definition of mapName, as
// getMapFieldInt does, into *dst, which a refusal leaves alone.
func setMapFieldInt(spec *btf.Spec, mapName string, member btf.Member, dst *uint32) error {
	v, err := getMapFieldInt(spec, mapName, member)
	if err != nil {
		return err
	}
	*dst = v
	return nil
}

// parseMapPinning reads the pinning member of m's definition, which must
// be LIBBPF_PIN_NONE or LIBBPF_PIN_BY_NAME. An inner map's definition may
// not have one. Each refusal is EINVAL with libbpf's message.
func parseMapPinning(spec *btf.Spec, member btf.Member, m *BpfMap, isInner bool) error {
	if isInner {
		return mapDefError(unix.EINVAL, "map '%s': inner def can't be pinned.", m.name)
	}
	v, err := getMapFieldInt(spec, m.name, member)
	if err != nil {
		return err
	}
	if v != libbpfPinNone && v != libbpfPinByName {
		return mapDefError(unix.EINVAL, "map '%s': invalid pinning value %d.", m.name, v)
	}
	m.pinning = v
	return nil
}

// parseMapSizeMember reads the key_size or value_size member of the
// definition of mapName, what naming the key or the value, into *size. A
// size an earlier member set, from the other size member or from the type
// member, must be the same, or the member is EINVAL with libbpf's
// "conflicting" message.
func parseMapSizeMember(spec *btf.Spec, mapName string, member btf.Member, what string, size *uint32) error {
	sz, err := getMapFieldInt(spec, mapName, member)
	if err != nil {
		return err
	}
	if *size != 0 && *size != sz {
		return mapDefError(unix.EINVAL, "map '%s': conflicting %s size %d != %d.", mapName, what, *size, sz)
	}
	*size = sz
	return nil
}

// parseMapTypeMember reads the key or value member of the definition of
// mapName, what naming which: a pointer to the key or value type, whose id
// goes to *typeID and whose size, as btf__resolve_size gives it, to *size.
// A size an earlier member set must be the same. A member type that is
// missing or not a pointer, and a size the earlier one differs from, are
// EINVAL, and a type without a size fails with the errno its resolution
// gave, each with libbpf's message.
func parseMapTypeMember(spec *btf.Spec, mapName string, member btf.Member, what string, size, typeID *uint32) error {
	t, err := spec.TypeByID(member.Type)
	if err != nil {
		return mapDefError(unix.EINVAL, "map '%s': %s type [%d] not found.", mapName, what, member.Type)
	}
	if t.Kind != btf.KindPtr {
		return mapDefError(unix.EINVAL, "map '%s': %s spec is not PTR: %s.", mapName, what, kindName(t))
	}
	sz := btfResolveSize(spec, t.SizeOrType)
	if sz < 0 {
		return mapDefError(unix.Errno(-sz), "map '%s': can't determine %s size for type [%d]: %d.", mapName, what, t.SizeOrType, sz)
	}
	if *size != 0 && int64(*size) != sz {
		return mapDefError(unix.EINVAL, "map '%s': conflicting %s size %d != %d.", mapName, what, *size, sz)
	}
	*size = uint32(sz)
	*typeID = t.SizeOrType
	return nil
}

// objectNameFromPath derives the object name from the base name up to the
// first dot, matching libbpf's file-name rule.
func objectNameFromPath(path string) string {
	base := filepath.Base(path)
	if i := strings.IndexByte(base, '.'); i >= 0 {
		base = base[:i]
	}
	return base
}

// errnoFromError extracts a syscall errno from an os or fs error.
func errnoFromError(err error) syscall.Errno {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno
	}
	return unix.EINVAL
}

// BpfObjectClose releases the object, closes any loaded descriptors and
// invalidates its maps and programs. A map's initial value is released too,
// so BpfMapInitialValue returns nil for it afterwards, and so is a
// struct_ops map's local and kernel value and the slots a map's definition
// initializes that the load did not write. The inner maps of maps of maps
// are destroyed, their placeholders closed. The memory the load mapped, an
// ARENA map's arena and the internal maps' values, is unmapped, so slices
// BpfMapInitialValue returned after the load must not be used afterwards.
// The BPF token the prepare created is closed, so a descriptor
// BpfObjectTokenFD returned must not be used afterwards either. It is safe
// to call more than once and on a nil object.
func BpfObjectClose(obj *BpfObject) {
	if obj == nil {
		return
	}
	obj.closeLoadFDs()
	obj.closeToken()
	destroyInnerMaps(obj.maps)
	unmapMaps(obj.maps)
	for _, m := range obj.maps {
		m.initialValue = nil
		m.stOps = nil
		m.initMapSlots = nil
		m.initProgSlots = nil
	}
	obj.arenaData = nil
	obj.closed = true
	obj.maps = nil
	obj.programs = nil
	obj.btf = nil
	obj.elf = nil
	obj.externs = nil
	obj.kconfigMap = nil
	obj.usdtMan = nil
	obj.usdtManErr = nil
	obj.funcPtrs = nil
}

// closeLoadFDs closes the BTF, map and program descriptors created by
// BpfObjectLoad and BpfProgramLoad, including the programs' copies of the
// maps with function pointers and the placeholders of the maps the load did
// not create, and drops the code kept for BpfProgramLoad and the kernel
// values of the struct_ops maps, which name those descriptors. It leaves
// the inner maps a load did not create or destroy, which BpfObjectClose
// destroys. It is idempotent and ignores close errors.
func (obj *BpfObject) closeLoadFDs() {
	obj.closeModuleBTFs()
	obj.closeFuncPtrMaps()
	if obj.btfFD >= 0 {
		unix.Close(obj.btfFD)
		obj.btfFD = -1
	}
	closeMapFDs(obj.maps)
	for _, m := range obj.maps {
		if m.stOps != nil {
			m.stOps.kernVData = nil
		}
	}
	for _, p := range obj.programs {
		p.loadCode = nil
		if p.fd >= 0 {
			unix.Close(p.fd)
			p.fd = -1
		}
	}
}

// BpfObjectName returns the object name used in diagnostics and pin paths.
func BpfObjectName(obj *BpfObject) string {
	if obj == nil {
		return ""
	}
	return obj.name
}

// BpfObjectNextMap returns the next map. The maps defined in the .maps BTF
// data section come first, in their declaration order, followed by the global
// data maps in ELF section order, the .kconfig map and then the struct_ops
// maps, in section and variable order. Pass nil to start; it returns nil
// after the last map. The order is stable for the lifetime of the object.
func BpfObjectNextMap(obj *BpfObject, prev *BpfMap) *BpfMap {
	if obj == nil {
		return nil
	}
	if prev == nil {
		if len(obj.maps) == 0 {
			return nil
		}
		return obj.maps[0]
	}
	for i, m := range obj.maps {
		if m == prev {
			if i+1 < len(obj.maps) {
				return obj.maps[i+1]
			}
			return nil
		}
	}
	return nil
}

// BpfObjectNextProgram returns the next program, in ELF section order and,
// within a section, in function order. Subprograms are skipped, because they
// are loaded only as part of the programs that call them. Pass nil to start;
// it returns nil after the last program.
func BpfObjectNextProgram(obj *BpfObject, prev *BpfProgram) *BpfProgram {
	if obj == nil {
		return nil
	}
	start := 0
	if prev != nil {
		i := slices.Index(obj.programs, prev)
		if i < 0 {
			return nil
		}
		start = i + 1
	}
	for _, p := range obj.programs[start:] {
		if !progIsSubprog(obj, p) {
			return p
		}
	}
	return nil
}

// BpfObjectFindMapByName returns the map with the given name, or nil.
//
// A name that starts with a dot is a section name: it finds the internal map
// of that section, such as ".data", ".rodata" or ".kconfig". Any other name
// must match the name BpfMapName returns, for example "counts" or the kernel
// name of an internal map such as "my_objec.data".
func BpfObjectFindMapByName(obj *BpfObject, name string) *BpfMap {
	if obj == nil {
		return nil
	}
	for _, m := range obj.maps {
		if strings.HasPrefix(name, ".") {
			if m.realName == name {
				return m
			}
			continue
		}
		if BpfMapName(m) == name {
			return m
		}
	}
	return nil
}

// findMapBySymbol returns the map whose ELF symbol matches, independent of a
// name changed by BpfMapReuseFD.
func findMapBySymbol(obj *BpfObject, symbol string) *BpfMap {
	if obj == nil {
		return nil
	}
	for _, m := range obj.maps {
		if m.symbolName == symbol {
			return m
		}
	}
	return nil
}

// BpfObjectFindProgramByName returns the program with the exact name, or nil.
// Subprograms are not found.
func BpfObjectFindProgramByName(obj *BpfObject, name string) *BpfProgram {
	if obj == nil {
		return nil
	}
	for _, p := range obj.programs {
		if !progIsSubprog(obj, p) && p.name == name {
			return p
		}
	}
	return nil
}
