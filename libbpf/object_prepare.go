// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf.c
// libbpf-source: src/btf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: bpf_object__prepare, bpf_object_prepare, bpf_object__probe_loading, bpf_object__load, bpf_object_load, bpf_object_prepare_progs, bpf_object__load_progs, bpf_object_post_load_cleanup, bpf_object_cleanup_btf, btf_load_into_kernel

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"errors"
	"fmt"
	"math"
	"slices"

	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// kernelLogSize is the size of the first buffer a BTF or program load that
// asks for a log gets when neither the program nor the object has one,
// libbpf's BPF_LOG_BUF_SIZE, the verifier's limit before Linux 5.2.
const kernelLogSize = math.MaxUint32 >> 8

// BpfObjectPrepare prepares an opened object for loading: it does all the
// work of BpfObjectLoad before the programs reach the kernel. Afterwards
// the maps exist, with their descriptors, and BpfProgramInsns returns each
// program's final code; BpfObjectLoad then loads the programs, and a MANUAL
// program can be loaded with BpfProgramLoad already. The kernel and module
// BTFs stay open until BpfObjectLoad is done with them, or until
// BpfObjectClose for an object with a MANUAL program.
//
// It first derives the object's BPF token, as BpfObjectOpenOpts.BpfTokenPath
// describes: a path the caller set that yields no token fails the prepare,
// and a token, once derived, goes with every map, program and BTF load of
// the object and stays open, even when the prepare or the load fails, until
// BpfObjectClose.
//
// It then resolves the .kconfig externs into the .kconfig map's initial
// value, from the open options' Kconfig text and the system kernel config,
// and the .ksyms externs: a typeless variable to its /proc/kallsyms
// address, a typed variable or kernel function to its ID in the running
// kernel's BTF or in a module BTF. Program references to them become
// constants, BPF_PSEUDO_BTF_ID loads and kfunc calls; a call to a missing
// weak kernel function is replaced with one the verifier rejects only when
// it is reachable.
//
// It then relocates each program that is not DISABLED. The CO-RE
// relocations match the running kernel's vmlinux BTF and, for a type
// vmlinux lacks, its module BTFs; with BpfObjectOpenOpts.BtfCustomPath they
// match that file alone, which a missing or malformed file fails with
// BtfParse's errno. A DISABLED program is one in a section that starts with
// '?' or turned off with BpfProgramSetAutoload: a DISABLED program gets no
// CO-RE relocation and no code, is not loaded and keeps descriptor -1, so a
// program the object cannot load, such as one without a type, can be left
// out. A MANUAL program, one in a section that starts with '!', is
// relocated with the others. A program gets a copy of every .text
// subprogram it calls, directly or through another subprogram, appended to
// its own code, with the calls and the function and line records
// relocated. A program whose code then has an indirect call, callx, also
// gets every static .text function that the read-only data it loads points
// to, such as the entries of a table of functions; a global function is not
// appended, because callx cannot call it.
//
// On a kernel with BTF_KIND_DECL_TAG, a program whose BTF function carries
// an exception_callback:<name> decl tag then gets the global .text function
// name appended, unless it already calls it, so the verifier finds the
// callback that bpf_throw returns through. The prepare fails with EINVAL
// when such a tag is not on a global function, is empty or names a static
// or hidden function, and with ENOENT when it names no .text function.
//
// Two fixups then change the object BTF, which BpfObjectBTF returns. On a
// kernel whose verifier does not read the arg:ctx decl tag, a global
// subprogram argument tagged __arg_ctx gets a copy of its function's BTF in
// which the argument points to the program type's context struct, and the
// calling program's function record names that copy. A .text subprogram
// whose symbol is global or weak with hidden or internal visibility gets
// static linkage in its BTF FUNC, so the verifier checks it in its caller's
// context.
//
// It then loads the BTF. On a kernel without BTF_KIND_DECL_TAG the kernel
// gets a copy in which every decl tag is a one-byte integer type, so the
// type ids do not change; the object BTF keeps its decl tags. The BTF load
// writes its log as BpfObjectOpenOpts.KernelLogBuf and KernelLogLevel
// describe. An object opened without BTF skips the static linkage fixup and
// the BTF load, and its maps and programs are created without BTF type ids
// and without function or line records, as are those of an object whose
// BTF the kernel refuses, unless a struct_ops section makes that a failure.
// It then creates the maps with their BTF type ids, each on the
// number of the placeholder descriptor the open gave it, so BpfMapFD
// returns the same number the open reserved, and skips a map whose
// autocreate flag is clear, which keeps the placeholder. It writes the
// initial contents of the internal maps and maps each one created with
// BPF_F_MMAPABLE into the process, writable or, for .rodata and .kconfig,
// read-only, so BpfMapInitialValue returns the kernel map's memory from
// then on, as it describes. It then patches the map, global variable and
// extern references into the programs' code. When the kernel rejects a map
// with its BTF type ids, the map is created again without BTF and its ids
// are cleared. A per-CPU data map starts with its section image on every
// possible CPU. The .rodata and .kconfig maps are frozen after their
// contents are written, so user space can read but not change them.
//
// The global __arena variables of an object's .addr_space.1 section go into
// the arena of its ARENA map: at the end of the arena when the verifier
// takes an ld_imm64 of a map value at any offset, at its start otherwise,
// and the prepare fails with E2BIG before it creates anything when the
// arena's pages cannot hold them. The ARENA map is mapped as soon as it is
// created, shared and writable where the kernel places it, and the
// variables, or what BpfMapSetInitialValue set, are copied in; the mapping
// lasts until BpfObjectClose. A reference to a variable loads the ARENA
// map's value at the variable's place in the arena.
//
// An array or hash of maps whose definition gives an inner map is created
// with that inner map as its template: the prepare creates the inner map
// right before the outer map, passes its descriptor in BPF_MAP_CREATE and
// destroys it once the kernel has answered, so BpfMapInnerMap reports none
// afterwards. A descriptor BpfMapSetInnerMapFD set is passed instead. A
// perf event array whose definition leaves max_entries 0 gets one entry per
// possible CPU.
//
// A map whose definition's values member initializes slots with maps, such
// as .values = { [0] = &inner }, gets them right after it is created and
// before it is pinned: each such slot is set to the descriptor of its map,
// which must already have been created, since the maps are created in
// order, and a kernel refusal fails the prepare with its errno and
// libbpf's "failed to initialize slot" message. A map the prepare takes
// from its pin path, or one BpfMapReuseFD gave a kernel map, keeps the
// slots it has. A program array's slots wait for BpfObjectLoad.
//
// The functions sit at a different offset in each program, so a program
// with callx gets its own copy of each read-only data map with function
// pointers that it references: a frozen single-element array, read-only for
// programs and named like the map, with the map's initial value in which
// each pointer is the byte offset of its function in that program, or 0 for
// a function the program does not hold. The kernel turns the offsets into
// addresses. The copies are not object maps: BpfObjectNextMap does not
// return them, and they are closed with the object or when the prepare or
// the load fails.
//
// On a kernel without global per-CPU data, which lets a program load a
// per-CPU array value directly, the per-CPU data maps are not created and
// keep their placeholder descriptor. Each program reference to one, or to a
// map BpfMapSetAutocreate turned off, becomes two helper calls the verifier
// rejects only if they are reachable, so an object whose programs do not
// use their .percpu variables still loads. A program that reaches a
// reference fails to load with EINVAL, and its log names the instruction
// and the map that was not created.
//
// Before the relocation, each struct_ops map the prepare creates is matched
// with the running kernel: its struct, named without a ___flavor suffix,
// must have a bpf_struct_ops_<name> value type in vmlinux or in a module,
// and the map's local value is copied, member by member and matched by
// name, into a kernel value of that type, as initKernStructOps describes.
// The programs its function pointers refer to become struct_ops programs of
// the kernel struct and member, against the module's BTF object for a
// module type. A struct_ops program that only maps the prepare does not
// create refer to, such as the maps of a section that starts with '?', is
// not loaded, and one such a map and a created map refer to is. The map is
// created with the kernel value type. A local member the kernel lacks fails
// the prepare with ENOTSUP unless it is zero, and a kernel without the
// value type fails it with ESRCH.
//
// A map with a pin path, from a LIBBPF_PIN_BY_NAME definition under
// BpfObjectOpenOpts.PinRootPath or from BpfMapSetPinPath, is not created
// when a map is pinned at that path: the prepare takes that map instead, as
// BpfMapReuseFD would, so the object's name, definition and map_extra
// become the pinned map's, and the map reports pinned. A pinned map of
// another type, key or value size, max_entries, flags or map_extra fails
// the prepare with EINVAL and libbpf's "parameter mismatch" message.
// Without a pinned map the prepare creates the map and pins it at the path,
// creating a missing parent directory with mode 0700; the path must be on
// bpffs. Every map is created with its definition's numa_node, which the
// kernel reads with BPF_F_NUMA_NODE, and map_extra, except an ARENA map, as
// BpfMapSetMapExtra describes.
//
// Once the prepare starts, the maps count as created: BpfMapSetAutocreate
// and BpfMapSetInitialValue return EBUSY, and BpfProgramSetLoadStrategy and
// BpfProgramSetAutoload EINVAL. The program setters that libbpf allows
// until the load, such as BpfProgramSetType, BpfProgramSetFlags,
// BpfProgramSetInsns and the log setters, still work, and what they change
// reaches the load.
//
// The caller must have opened the object with BpfObjectOpenFile or
// BpfObjectOpenMem. It returns EINVAL for a nil or closed object and, with
// "prepare loading can't be attempted twice" in the log, for an object
// BpfObjectPrepare or BpfObjectLoad already ran on, whether it succeeded or
// not. A failed prepare leaves the object as a failed BpfObjectLoad does,
// which BpfObjectLoad describes, and BpfObjectLoad then returns EINVAL. An
// error of the prepare itself carries the bpf_object__prepare op, and one
// of a step with its own op keeps it, such as bpf_btf_load with the
// kernel's log or bpf_object__create_maps. A prepared object that is never
// loaded is released by BpfObjectClose like a loaded one; the maps the
// prepare pinned stay pinned.
func BpfObjectPrepare(obj *BpfObject) error {
	const op = "bpf_object__prepare"

	if obj == nil {
		return &Error{Op: op, Errno: unix.EINVAL}
	}
	if obj.closed {
		return &Error{Op: op, Errno: unix.EINVAL, Log: "object is closed"}
	}
	if obj.state >= objPrepared {
		return &Error{
			Op:    op,
			Errno: unix.EINVAL,
			Log:   fmt.Sprintf("object '%s': prepare loading can't be attempted twice", obj.name),
		}
	}
	return objectPrepare(obj, op)
}

// BpfObjectLoad loads the object into the kernel. An object BpfObjectPrepare
// did not prepare is prepared first, as it describes; one it prepared is
// not prepared again. It then loads every AUTO program, in program order,
// from the code the prepare relocated, or from what BpfProgramSetInsns set
// since, with each program's log level and buffer, as BpfProgramSetLogLevel
// and BpfProgramSetLogBuf describe. A DISABLED program is not loaded and a
// MANUAL program, one in a section that starts with '!', is left to
// BpfProgramLoad. A subprogram is loaded only as part of the programs that
// call it and has no descriptor. On a kernel with fd_array_cnt every
// program is loaded with the object's arena bound through the fd array,
// whether its instructions refer to the map or not.
//
// Once the programs are loaded, each program array whose definition's
// values member initializes slots, such as .values = { [0] = &prog }, gets
// them: each such slot is set to the descriptor of its program, also when
// the prepare took the map from its pin path. A MANUAL program
// BpfProgramLoad has not loaded by then fails the load with EINVAL and
// libbpf's "is MANUAL but not loaded" message. A program that is not loaded
// for another reason, such as a DISABLED one, and a program array that was
// not created, are passed to the kernel as libbpf passes them, so its
// refusal fails the load with its errno and libbpf's "failed to initialize
// slot" message. Then the kernel value of each struct_ops map the prepare
// created holds the descriptors of its programs; BpfMapAttachStructOps
// registers it.
// The kernel and module BTFs are released when the load returns, unless the
// object has a MANUAL program; then BpfObjectClose releases them.
//
// After the load, BpfProgramInsns returns each main program's final code
// and each subprogram's own instructions with its CO-RE relocations
// applied and its subprogram address loads marked BPF_PSEUDO_FUNC, as
// after the prepare.
//
// The descriptors stay in the object and are closed by BpfObjectClose. The
// caller must have opened the object with BpfObjectOpenFile or
// BpfObjectOpenMem. An object can be loaded only once: a second
// BpfObjectLoad returns EINVAL with "load can't be attempted twice" in the
// log, whether the first one succeeded or failed, and so does a load after
// a failed BpfObjectPrepare. On failure, of the load or of the prepare it
// ran, the object is left unloaded, with every map and program descriptor
// closed, including the map placeholders and the maps BpfMapReuseFD put in
// place, so BpfMapFD returns -1; an inner map the prepare did not create,
// or failed to create, keeps its placeholder until BpfObjectClose, as in
// libbpf. Every pinned map that was not reused is unpinned: one the
// prepare created and pinned, and one BpfObjectPinMaps or BpfMapPin pinned
// between a BpfObjectPrepare and the failed load. A reused map stays
// pinned: one the prepare took from its pin path, or one BpfMapReuseFD gave
// a kernel map, even when the prepare pinned it. The
// error carries the verifier log when the kernel produced one; the BTF
// fixups already applied stay in the object BTF. Its maps still count as
// created, so BpfMapSetInitialValue returns EBUSY and the element
// operations return EINVAL. The failed object can still be closed with
// BpfObjectClose. An error of the load or of the prepare it ran carries
// the bpf_object__load op, unless a step has its own, as BpfObjectPrepare
// describes.
func BpfObjectLoad(obj *BpfObject) error {
	const op = "bpf_object__load"

	if obj == nil {
		return &Error{Op: op, Errno: unix.EINVAL}
	}
	if obj.closed {
		return &Error{Op: op, Errno: unix.EINVAL, Log: "object is closed"}
	}
	if obj.state >= objLoaded {
		return &Error{
			Op:    op,
			Errno: unix.EINVAL,
			Log:   fmt.Sprintf("object '%s': load can't be attempted twice", obj.name),
		}
	}
	if obj.state < objPrepared {
		if err := objectPrepare(obj, op); err != nil {
			return err
		}
	}

	err := loadObjectPrograms(obj)
	obj.postLoadCleanup()
	obj.state = objLoaded
	if err != nil {
		obj.loadFailed = true
		unpinLoadPins(obj)
		obj.closeLoadFDs()
		return err
	}
	return nil
}

// objectPrepare prepares obj, which is open and not prepared, for the call
// op. On failure it unpins the maps the prepare pinned, unless they were
// reused, closes the descriptors the prepare created and marks the object
// loaded, so it can be neither prepared nor loaded again, and returns the
// error with op, as callerOp describes.
func objectPrepare(obj *BpfObject, op string) error {
	obj.state = objPrepared
	if err := prepareObject(obj); err != nil {
		unpinLoadPins(obj)
		obj.closeLoadFDs()
		obj.state = objLoaded
		obj.loadFailed = true
		return callerOp(err, op)
	}
	return nil
}

// callerOp gives err the op of the call the caller made, bpf_object__prepare
// or bpf_object__load, when the prepare named it after the object call
// itself rather than after one of its steps. The prepare names such errors
// bpf_object__load.
func callerOp(err error, op string) error {
	var e *Error
	if errors.As(err, &e) && e.Op == "bpf_object__load" {
		e.Op = op
	}
	return err
}

// prepareObject does the work of BpfObjectPrepare on obj. On failure the
// caller closes the descriptors it created. The kernel BTFs it reads stay
// open for the load.
func prepareObject(obj *BpfObject) error {
	obj.hasManualProgs = slices.ContainsFunc(obj.programs, func(p *BpfProgram) bool {
		return p.loadStrategy == BPF_PROG_LOAD_STRATEGY_MANUAL
	})
	if err := prepareToken(obj); err != nil {
		return err
	}
	probeLoading(obj)
	if err := loadVmlinuxBTF(obj); err != nil {
		return err
	}
	if err := resolveExterns(obj); err != nil {
		return err
	}
	if err := initKernStructOpsMaps(obj); err != nil {
		return err
	}
	adjustStructOpsAutoload(obj)

	ext, kernelBTFs, err := objectCoreRelocations(obj)
	if err != nil {
		return &Error{
			Op:    "bpf_object__relocate_core",
			Errno: errnoFromError(err),
			Log:   err.Error(),
		}
	}
	codes, ownInsns, err := relocateObject(obj, ext, kernelBTFs, featureFn(obj, &featArgCtxTag), featureFn(obj, &featBtfDeclTag), featureFn(obj, &featLdimm64FullRangeOff))
	if err != nil {
		return err
	}
	if err := sanitizeAndLoadBTF(obj); err != nil {
		return err
	}
	if err := createMaps(obj, obj.btfFD, featureFn(obj, &featPercpuData)); err != nil {
		return err
	}
	if err := relocateObjectData(codes, createFuncPtrMap); err != nil {
		return err
	}
	setFinalInsns(codes, ownInsns)
	return nil
}

// probeLoading raises RLIMIT_MEMLOCK before the prepare's first load, as
// sys.BumpRlimitMemlock describes, and prints libbpf's warning when the
// kernel refuses the new limit; the prepare goes on either way. It does not
// load the trivial program libbpf loads next to learn whether the kernel
// loads BPF at all (DEVIATIONS 55): the prepare fails at its first map or
// program instead. An object with a BPF token skips the step, warning
// included, as libbpf does; its loads still raise the limit.
func probeLoading(obj *BpfObject) {
	if obj.tokenFD != 0 {
		return
	}
	if err := sys.BumpRlimitMemlock(); err != nil {
		prWarn("Failed to bump RLIMIT_MEMLOCK (err = %s), you might need to do it explicitly!\n", libbpfErrstr(errnoFromError(err)))
	}
}

// loadObjectBTF loads kernBTF, obj's BTF as the kernel takes it, with the
// object's BPF token, if any, and returns its descriptor. The first attempt
// asks for no log, unless the object has a KernelLogLevel, and a failed
// attempt without a log is tried again at level 1, the only level the
// kernel's BTF log has. The log goes to the
// object's KernelLogBuf or to a buffer of the load's own, as kernelLogBuf
// gives it; the kernel refuses a log that does not fit with ENOSPC, and the
// load then tries again with an own buffer twice as large. The error of a
// failed load carries the log.
func loadObjectBTF(obj *BpfObject, kernBTF []byte) (int, error) {
	var level uint32
	if obj.logLevel != 0 {
		level = 1
	}
	var logBuf []byte
	own := false
	for {
		if level != 0 {
			logBuf, own = kernelLogBuf(objectLogBuf(obj), len(logBuf))
		}
		fd, err := sys.BtfLoad(kernBTF, logBuf, level, obj.tokenFD)
		switch {
		case err == nil:
			return fd, nil
		case level == 0:
			level = 1
		case !retryLogENOSPC(err, own, logBuf):
			return -1, &Error{Op: "bpf_btf_load", Errno: errnoFromError(err), Log: verifierLogString(logBuf)}
		}
	}
}

// objectLogBuf returns the first KernelLogSize bytes of the KernelLogBuf obj
// was opened with, or nil when the size is 0.
func objectLogBuf(obj *BpfObject) []byte {
	if obj.logSize != 0 {
		return obj.logBuf[:obj.logSize]
	}
	return nil
}

// kernelLogBuf returns the buffer a load that asks for a log passes the
// kernel and whether it is the load's own: given, the caller's buffer,
// unless it is empty, and otherwise a new one of kernelLogSize bytes or
// twice prev, the size of the load's previous own buffer.
func kernelLogBuf(given []byte, prev int) ([]byte, bool) {
	if len(given) != 0 {
		return given, false
	}
	return make([]byte, max(kernelLogSize, 2*prev)), true
}

// retryLogENOSPC reports whether a load that failed with err, writing its
// log to logBuf, is tried again with a larger own buffer: when the kernel
// ran out of room in a buffer of the load's own, and twice its size still
// fits the 32-bit log size.
func retryLogENOSPC(err error, own bool, logBuf []byte) bool {
	return own && errors.Is(err, unix.ENOSPC) && len(logBuf) <= math.MaxUint32/2
}

// setFinalInsns makes each main program's relocated code, as BpfObjectLoad
// or BpfProgramLoad loads it, the instructions that BpfProgramInsns returns
// and the program's load code, and the own instructions in ownInsns of each
// subprogram and DISABLED program theirs, as libbpf leaves them after the
// prepare. All are the prepare's own copies, so the object file's section
// data stays unchanged.
func setFinalInsns(codes []*progCode, ownInsns map[*BpfProgram][]byte) {
	for _, code := range codes {
		code.prog.insns = code.insns
		code.prog.loadCode = code
	}
	for p, insns := range ownInsns {
		p.insns = insns
	}
}

// loadObjectPrograms loads every AUTO main program of obj, in program order,
// from the code the prepare kept for it, then writes the program array
// slots the open read, as initProgArrays describes, and then gives the
// struct_ops maps' kernel values the descriptors of their programs. The
// first failure stops it.
func loadObjectPrograms(obj *BpfObject) error {
	license := append([]byte(obj.license), 0)
	for _, p := range obj.programs {
		if p.loadCode == nil || p.loadStrategy != BPF_PROG_LOAD_STRATEGY_AUTO {
			continue
		}
		if err := loadProgram(obj, p.loadCode, license); err != nil {
			return err
		}
	}
	if err := initProgArrays(obj); err != nil {
		return err
	}
	return prepareStructOps(obj)
}

// postLoadCleanup releases what only the object load needed: the kernel BTFs
// and the fd array, as cleanupKernelBTFs describes. Each program keeps its
// code, with the function and line records BpfProgramClone sends, until
// BpfObjectClose, as libbpf keeps a program's records.
func (obj *BpfObject) postLoadCleanup() {
	obj.cleanupKernelBTFs()
}

// cleanupKernelBTFs releases the kernel BTFs and the fd array, unless the
// object has a MANUAL program, which BpfProgramLoad may still load against
// them; BpfObjectClose releases them then.
func (obj *BpfObject) cleanupKernelBTFs() {
	if !obj.hasManualProgs {
		obj.closeModuleBTFs()
	}
}
