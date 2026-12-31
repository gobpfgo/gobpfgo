// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf.c
// libbpf-source: src/bpf.c
// libbpf-commit: cd87fc1534600d92aaaad4b8bc086d0b3b2da4f5
// libbpf-symbols: bpf_object_load_prog, bpf_object__create_maps, bpf_object__create_map, map_set_def_max_entries, bpf_object__populate_internal_map, bpf_map_create, bpf_prog_load, bpf_prog_bind_map, adjust_prog_btf_ext_info, bpf_program__record_reloc, bpf_object__relocate_data, poison_map_ldimm64, poison_kfunc_call

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	"github.com/gobpfgo/gobpfgo/internal/elf"
	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// Source register values of a relocated ld_imm64 instruction.
const (
	bpfPseudoMapFD    = 1
	bpfPseudoMapValue = 2
	bpfPseudoBtfID    = 3
)

// bpfPseudoKfuncCall is the source register of a call to a kernel function.
const bpfPseudoKfuncCall = 2

// poisonCallKfuncBase is the helper ID a call to an unresolved weak kernel
// function gets, plus the extern's index. The verifier rejects the call with
// that ID only if it is reachable.
const poisonCallKfuncBase = 2002000000

// poisonLdimm64MapBase is the helper ID of the two calls that replace a
// reference to a map the load did not create, plus the map's index in the
// object's maps. The verifier rejects the call only if it is reachable.
const poisonLdimm64MapBase = 2001000000

// Field offsets of struct bpf_func_info, the function record of
// BPF_PROG_LOAD.
const (
	bpfFuncInfoOffInsnOff = 0
	bpfFuncInfoOffTypeID  = 4
)

// mapTakesBTF reports whether BPF_MAP_CREATE accepts the object BTF and the
// key and value type ids for a map type. The kernel rejects them for maps that
// store descriptors or raw values instead of BTF-described elements.
func mapTakesBTF(mapType BpfMapType) bool {
	switch mapType {
	case BPF_MAP_TYPE_PERF_EVENT_ARRAY,
		BPF_MAP_TYPE_CGROUP_ARRAY,
		BPF_MAP_TYPE_STACK_TRACE,
		BPF_MAP_TYPE_ARRAY_OF_MAPS,
		BPF_MAP_TYPE_HASH_OF_MAPS,
		BPF_MAP_TYPE_DEVMAP,
		BPF_MAP_TYPE_DEVMAP_HASH,
		BPF_MAP_TYPE_CPUMAP,
		BPF_MAP_TYPE_XSKMAP,
		BPF_MAP_TYPE_SOCKMAP,
		BPF_MAP_TYPE_SOCKHASH,
		BPF_MAP_TYPE_QUEUE,
		BPF_MAP_TYPE_STACK,
		BPF_MAP_TYPE_ARENA:
		return false
	}
	return true
}

// loadProgram loads the relocated code of one main program and records its
// descriptor in the program; it reads nothing back from the kernel about the
// program. The code carries the subprograms the program calls and their
// function and line records. A program without a type, because no section
// definition matched its section and BpfProgramSetType did not give it one,
// returns EINVAL before anything reaches the kernel, and so does a
// struct_ops program without an attach BTF id: one no struct_ops map refers
// to, unless BpfProgramSetAttachTarget set the id, and a program
// BpfProgramSetInsns left without instructions. A program with a section
// definition is then prepared as prepareProgLoad describes, and one a custom
// handler matched goes through the handler's ProgPrepareLoadFn, as
// prepareLoadAttr describes, once its attributes are built, the object's
// BPF token, if any, among them. The load asks
// for the verifier log as BpfProgramSetLogLevel describes, as progLoadRetry
// sends it. A program the kernel takes gets the object's .rodata maps bound,
// as bindRodataMaps describes.
func loadProgram(obj *BpfObject, code *progCode, license []byte) error {
	p := code.prog
	logLevel := p.logLevel
	switch {
	case p.progType == BPF_PROG_TYPE_UNSPEC:
		return &Error{
			Op:    "bpf_object__load",
			Errno: unix.EINVAL,
			Log:   fmt.Sprintf("prog '%s': missing BPF prog type, check ELF section name '%s'", p.name, p.sectionName),
		}
	case p.progType == BPF_PROG_TYPE_STRUCT_OPS && p.attachBTFID == 0:
		return &Error{
			Op:    "bpf_object__load",
			Errno: unix.EINVAL,
			Log:   fmt.Sprintf("prog '%s': SEC(\"struct_ops\") program isn't referenced anywhere, did you forget to use it?", p.name),
		}
	case len(code.insns) == 0:
		return &Error{Op: "bpf_object__load", Errno: unix.EINVAL, Log: fmt.Sprintf("prog '%s': no instructions", p.name)}
	}
	if err := prepareProgLoad(p); err != nil {
		return &Error{
			Op:    "bpf_object__load",
			Errno: errnoFromError(err),
			Log:   err.Error(),
		}
	}

	attr := progLoadAttr(obj, code, 0)
	bindArena(obj, attr, featureFn(obj, &featFdArrayCnt))
	setProgToken(attr, obj.tokenFD)
	fdArray, err := prepareLoadAttr(p, code, attr, fdArrayBytes(obj))
	if err != nil {
		return err
	}
	fd, logBuf, err := progLoadRetry(obj, code, attr, logLevel, license, fdArray)
	if err != nil {
		fixupVerifierLog(obj, code, logBuf)
		return &Error{
			Op:    "bpf_prog_load",
			Errno: errnoFromError(err),
			Log:   p.name + ": " + verifierLogString(logBuf),
		}
	}
	bindRodataMaps(obj, p, fd)
	p.fd = fd
	return nil
}

// bindRodataMaps binds every .rodata map of obj to the program p the kernel
// just loaded as fd, with BPF_PROG_BIND_MAP. The kernel then lists each
// such map among the program's maps, also when the program's code does not
// use it, so the map lives as long as the program after BpfObjectClose
// and a tool that reads a program's maps, such as bpftool showing the
// bpf_metadata_ variables of .rodata, finds it. A bind the kernel refuses,
// for a .rodata map the prepare did not create among others, prints
// libbpf's warning and the load goes on. The kernel has the command from
// Linux 5.10, the port's floor, so it is not probed first.
func bindRodataMaps(obj *BpfObject, p *BpfProgram, fd int) {
	for _, m := range obj.maps {
		if m.libbpfType != libbpfMapRodata {
			continue
		}
		if err := sys.ProgBindMap(fd, m.fd, 0); err != nil {
			prWarn("prog '%s': failed to bind map '%s': %s\n", p.name, m.realName, libbpfErrstr(errnoFromError(err)))
		}
	}
}

// progLoadRetry sends code with attr and the fd array fdArray and returns
// the descriptor and the log buffer the kernel wrote, if any. The first
// attempt asks for logLevel, the program's log level when its load
// started, before a ProgPrepareLoadFn could change it; at level 0 it
// passes no buffer, and when it fails the load is tried again at level 1,
// so a failed load always has a log. A load that
// asks for a log writes it to the program's buffer, the object's or one of
// the load's own, as kernelLogBuf gives it; the kernel refuses a log that
// does not fit with ENOSPC, even for a program it verified, and the load
// then tries again with an own buffer twice as large.
func progLoadRetry(obj *BpfObject, code *progCode, attr *sys.ProgLoadAttr, logLevel uint32, license, fdArray []byte) (int, []byte, error) {
	var logBuf []byte
	own := false
	for {
		if logLevel != 0 {
			logBuf, own = kernelLogBuf(progLogBuf(obj, code.prog), len(logBuf))
		}
		attr.LogLevel = logLevel
		funcInfo, lineInfo := code.funcInfo, code.lineInfo
		if attr.ProgBtfFD == 0 {
			// bpf_object_load_prog sends the records only when it has
			// both the BTF function feature and a BTF descriptor.
			funcInfo, lineInfo = nil, nil
		}
		fd, err := sys.ProgLoad(attr, code.insns, license, logBuf, funcInfo, lineInfo, fdArray)
		switch {
		case err == nil:
			return fd, logBuf, nil
		case logLevel == 0:
			logLevel = 1
		case !retryLogENOSPC(err, own, logBuf):
			return -1, logBuf, err
		}
	}
}

// progLogBuf returns the part of the caller's log buffer a load of p may
// write: the first logSize bytes of the buffer BpfProgramSetLogBuf gave p,
// or else the object's, as objectLogBuf gives it, or nil.
func progLogBuf(obj *BpfObject, p *BpfProgram) []byte {
	if p.logBuf != nil {
		return p.logBuf[:p.logSize]
	}
	return objectLogBuf(obj)
}

// progLoadAttr returns the BPF_PROG_LOAD attributes of code, the relocated
// code of a main program of obj: the program's type, flags, name and attach
// settings, the instruction count, the given verifier log level, the object BTF and
// the function and line record counts, with a record size only for a kind
// that has records, and obj's kern_version, as libbpf sends it. The caller
// passes the instructions, license, log and records themselves. A kernel
// that refused the object's BTF leaves obj.btfFD -1: the attribute sends no
// BTF, and the function and line records do not go with it.
func progLoadAttr(obj *BpfObject, code *progCode, logLevel uint32) *sys.ProgLoadAttr {
	p := code.prog
	var btfFD uint32
	if obj.btfFD >= 0 {
		btfFD = uint32(obj.btfFD)
	}
	attr := &sys.ProgLoadAttr{
		ProgType:           uint32(p.progType),
		InsnCnt:            uint32(len(code.insns) / bpfInsnLength),
		LogLevel:           logLevel,
		KernVersion:        obj.kernVersion,
		ProgFlags:          p.progFlags,
		ExpectedAttachType: uint32(p.expectedAttachType),
		ProgBtfFD:          btfFD,
		AttachBtfID:        p.attachBTFID,
		AttachProgFD:       uint32(p.attachProgFD),
		AttachBtfObjFD:     int32(p.attachBTFObjFD),
		FuncInfoRecSize:    btf.FuncInfoMinSize,
		FuncInfoCnt:        uint32(len(code.funcInfo) / btf.FuncInfoMinSize),
		LineInfoRecSize:    btf.LineInfoMinSize,
		LineInfoCnt:        uint32(len(code.lineInfo) / btf.LineInfoMinSize),
	}
	if len(code.funcInfo) == 0 || btfFD == 0 {
		attr.FuncInfoRecSize = 0
		attr.FuncInfoCnt = 0
	}
	if len(code.lineInfo) == 0 || btfFD == 0 {
		attr.LineInfoRecSize = 0
		attr.LineInfoCnt = 0
	}
	attr.SetProgName(p.name)
	return attr
}

// createMaps creates the maps of obj with the object BTF btfFD, in two
// rounds: first the maps without static slots of their own, then the outer
// maps whose slots name other maps, so that every map a slot names is created
// before its slot is written. Two rounds suffice because the kernel allows
// only one level of map-in-map. A map whose autocreate flag is clear is
// skipped and keeps its placeholder descriptor. A per-CPU data map gets the
// flag cleared first when percpuData reports that the kernel has no global
// per-CPU data; percpuData is called only for such a map. A map with a pin
// path takes the map pinned there or is pinned there, as createPinnedMap
// describes.
func createMaps(obj *BpfObject, btfFD int, percpuData func() bool) error {
	rounds := mapCreationRounds(obj.maps)
	for _, round := range rounds {
		for _, m := range round {
			gateMapAutocreate(m, percpuData)
			if !m.autocreate {
				continue
			}
			if err := mapSetDefMaxEntries(m); err != nil {
				return err
			}
			if err := createPinnedMap(m, btfFD); err != nil {
				return err
			}
		}
	}
	return nil
}

// mapCreationRounds splits maps into the two rounds createMaps creates them
// in: the first holds the maps without static slots of their own, program
// arrays among them, and the second the ones with. Each map appears once, in
// its order within maps inside its round.
func mapCreationRounds(maps []*BpfMap) [2][]*BpfMap {
	var rounds [2][]*BpfMap
	for _, m := range maps {
		round := 0
		if mapHasStaticSlots(m) {
			round = 1
		}

		rounds[round] = append(rounds[round], m)
	}

	return rounds
}

// mapHasStaticSlots reports whether a created map writes its slots with maps
// right away: one that names slot targets and is not a program array, whose
// slots wait for the programs to load instead.
func mapHasStaticSlots(m *BpfMap) bool {
	return len(m.initMapSlots) != 0 && m.mapType != BPF_MAP_TYPE_PROG_ARRAY
}

// mapSetDefMaxEntries gives a perf event array whose definition left
// max_entries 0 one entry per possible CPU, and fails when the possible
// CPUs cannot be read.
func mapSetDefMaxEntries(m *BpfMap) error {
	if m.mapType != BPF_MAP_TYPE_PERF_EVENT_ARRAY || m.maxEntries != 0 {
		return nil
	}
	nrCPUs := libbpfNumPossibleCPUs()
	if nrCPUs < 0 {
		return &Error{
			Op:    "bpf_object__create_maps",
			Errno: unix.Errno(-nrCPUs),
			Log:   fmt.Sprintf("map '%s': failed to determine number of system CPUs: %d", m.name, nrCPUs),
		}
	}
	m.maxEntries = uint32(nrCPUs)
	return nil
}

// gateMapAutocreate clears the autocreate flag of a per-CPU data map when
// percpuData reports that the kernel cannot load a per-CPU array value. The
// map is then not created, and the program references to it are poisoned.
func gateMapAutocreate(m *BpfMap, percpuData func() bool) {
	if m.libbpfType == libbpfMapPercpu && !percpuData() {
		m.autocreate = false
	}
}

// createMap creates m with the object BTF, as createKernelMap describes. A
// reused map keeps its descriptor and is left as it is. A global data map
// gets its initial contents after creation, and an ARENA map is mapped and
// gets the global __arena variables, as mmapArena describes. A created map
// that writes its slots with maps right away, as mapHasStaticSlots describes,
// then gets them, as initMapInMapSlots describes. It reads nothing back from
// the kernel about the map.
func createMap(m *BpfMap, btfFD int) error {
	if m.reused {
		return nil
	}
	if err := createKernelMap(m, btfFD, m.obj.token()); err != nil {
		return err
	}
	if m.libbpfType != libbpfMapUnspec {
		if err := populateInternalMap(m); err != nil {
			return err
		}
	} else if m.mapType == BPF_MAP_TYPE_ARENA {
		if err := mmapArena(m); err != nil {
			return err
		}
	}
	if mapHasStaticSlots(m) {
		return initMapInMapSlots(m)
	}
	return nil
}

// createKernelMap creates m in the kernel with the object BTF and the
// object's BPF token tokenFD, 0 for none. The new map takes the number of
// m's placeholder descriptor, which the open created, and the descriptor the
// kernel returned is closed, so the number does not change. When the kernel
// rejects a map created with BTF type ids, the map is created once more
// without BTF and its ids are cleared.
//
// A map-in-map is created with its inner map descriptor, as
// innerMapCreateFD describes; once the kernel has answered, whether it
// created the map or not, the inner map is destroyed.
func createKernelMap(m *BpfMap, btfFD, tokenFD int) error {
	attr := newMapCreateAttr(m, btfFD, tokenFD)
	if bpfMapIsStructOps(m) {
		setStructOpsCreateAttr(attr, m)
	}
	if bpfMapTypeIsMapInMap(m.mapType) {
		innerFD, err := innerMapCreateFD(m, btfFD, tokenFD)
		if err != nil {
			return err
		}
		attr.InnerMapFD = innerFD
	}
	if !mapTakesBTF(m.mapType) {
		clearMapBTF(attr, m)
	}
	attr.SetMapName(m.name)

	fd, err := sys.MapCreate(attr, nil)
	if err != nil && mapCreateSendsBTF(attr) {
		prWarn("Error in bpf_create_map_xattr(%s): %s. Retrying without BTF.\n", m.name, libbpfErrstr(errnoFromError(err)))
		clearMapBTF(attr, m)
		fd, err = sys.MapCreate(attr, nil)
	}
	if bpfMapTypeIsMapInMap(m.mapType) {
		destroyInnerMap(m)
	}
	if err != nil {
		return &Error{Op: "bpf_map_create", Errno: errnoFromError(err), Log: m.name}
	}
	if err := sys.ReuseFD(m.fd, fd); err != nil {
		return &Error{Op: "bpf_map_create", Errno: errnoFromError(err), Log: m.name}
	}
	return nil
}

// newMapCreateAttr returns the BPF_MAP_CREATE attributes of m's definition
// with the object BTF btfFD: the type, sizes, flags, NUMA node, the
// map_extra mapCreateExtra gives, the BTF key and value types and the BPF
// token tokenFD with BPF_F_TOKEN_FD, unless it is 0.
func newMapCreateAttr(m *BpfMap, btfFD, tokenFD int) *sys.MapCreateAttr {
	attr := &sys.MapCreateAttr{
		MapType:    uint32(m.mapType),
		KeySize:    m.keySize,
		ValueSize:  m.valueSize,
		MaxEntries: m.maxEntries,
		MapFlags:   m.mapFlags,
		NumaNode:   m.numaNode,
		MapExtra:   mapCreateExtra(m),
	}
	// bpf_object__create_map sends the map's BTF types only when the object
	// has a BTF descriptor, so a kernel that refused the object BTF gets a
	// map without one.
	if btfFD >= 0 {
		attr.BtfFD = uint32(btfFD)
		attr.BtfKeyTypeID = m.btfKeyTypeID
		attr.BtfValueTypeID = m.btfValueTypeID
	}
	setMapToken(attr, tokenFD)
	return attr
}

// innerMapCreateFD returns the inner map descriptor BPF_MAP_CREATE takes
// for the map-in-map m. When m has an inner map from its definition, it
// creates that map first, with the outer map's object BTF btfFD and token
// tokenFD, since the inner map has no object of its own, on the inner map's
// placeholder number, which becomes m's inner map descriptor; a failed
// creation leaves the inner map with its placeholder and fails with
// libbpf's message. The descriptor
// BpfMapSetInnerMapFD set is used as it is. Without either, or with a
// negative descriptor, the field stays 0 and the kernel refuses m.
func innerMapCreateFD(m *BpfMap, btfFD, tokenFD int) (uint32, error) {
	if inner := m.innerMap; inner != nil {
		if err := mapSetDefMaxEntries(inner); err != nil {
			return 0, err
		}
		if err := createKernelMap(inner, btfFD, tokenFD); err != nil {
			errno := errnoFromError(err)
			return 0, &Error{
				Op:    "bpf_map_create",
				Errno: errno,
				Log:   fmt.Sprintf("map '%s': failed to create inner map: %s", m.name, libbpfErrstr(errno)),
			}
		}
		m.innerMapFD = inner.fd
	}
	if m.innerMapFD < 0 {
		return 0, nil
	}
	return uint32(m.innerMapFD), nil
}

// setStructOpsCreateAttr gives the creation of the struct_ops map m the
// kernel value type the load found and, for a type in a module, the
// module's BTF descriptor with BPF_F_VTYPE_BTF_OBJ_FD. The object BTF stays,
// without a value type id: the kernel reads the value type from vmlinux or
// the module.
func setStructOpsCreateAttr(attr *sys.MapCreateAttr, m *BpfMap) {
	attr.BtfVmlinuxValueTypeID = m.btfVmlinuxValueTypeID
	if m.modBTFFD >= 0 {
		attr.ValueTypeBtfObjFD = int32(m.modBTFFD)
		attr.MapFlags |= BPF_F_VTYPE_BTF_OBJ_FD
	}
	attr.BtfValueTypeID = 0
}

// mapCreateSendsBTF reports whether attr passes a BTF key or value type id
// to BPF_MAP_CREATE, so that a failed creation is retried without BTF.
func mapCreateSendsBTF(attr *sys.MapCreateAttr) bool {
	return attr.BtfKeyTypeID != 0 || attr.BtfValueTypeID != 0
}

// clearMapBTF removes the object BTF and the key and value type ids from the
// creation attributes of m, and the type ids from m itself, so the map is
// created without BTF and reports no BTF types.
func clearMapBTF(attr *sys.MapCreateAttr, m *BpfMap) {
	attr.BtfFD = 0
	attr.BtfKeyTypeID = 0
	attr.BtfValueTypeID = 0
	m.btfKeyTypeID = 0
	m.btfValueTypeID = 0
}

// populateInternalMap writes the initial value into the only element of an
// internal map with one BPF_MAP_UPDATE_ELEM, then freezes a read-only data or
// .kconfig map so user space cannot change it. A per-CPU data map gets the
// initial value on every possible CPU and stays writable through the
// element calls. It then maps the map's value into the process, as
// mmapInternalMap describes.
func populateInternalMap(m *BpfMap) error {
	key := make([]byte, internalMapKeySize)

	var err error
	if m.libbpfType == libbpfMapPercpu {
		err = updatePercpuMap(func(value []byte, flags uint64) error {
			return sys.MapUpdateElem(m.fd, key, value, flags)
		}, m.initialValue, libbpfNumPossibleCPUs())
	} else {
		err = sys.MapUpdateElem(m.fd, key, m.initialValue, 0)
	}
	if err != nil {
		return &Error{
			Op:    "bpf_map_update_elem",
			Errno: errnoFromError(err),
			Log:   fmt.Sprintf("map '%s': failed to set initial contents", BpfMapName(m)),
		}
	}

	if m.libbpfType == libbpfMapRodata || m.libbpfType == libbpfMapKconfig {
		if err := sys.MapFreeze(m.fd); err != nil {
			return &Error{
				Op:    "bpf_map_freeze",
				Errno: errnoFromError(err),
				Log:   fmt.Sprintf("map '%s': failed to freeze as read-only", BpfMapName(m)),
			}
		}
	}
	return mmapInternalMap(m)
}

// updatePercpuMap sets every possible CPU of a per-CPU map to image with
// update. A kernel that takes BPF_F_ALL_CPUS gets the single value; a kernel
// that rejects the flag with EINVAL gets one padded copy per CPU with flags 0.
func updatePercpuMap(update func(value []byte, flags uint64) error, image []byte, numCPU int) error {
	if err := update(image, BPF_F_ALL_CPUS); err == nil {
		return nil
	} else if !errors.Is(err, unix.EINVAL) {
		return err
	}
	if numCPU < 0 {
		return unix.Errno(-numCPU)
	}
	return update(percpuInitialValue(image, numCPU), 0)
}

// percpuInitialValue returns the element value that sets every one of numCPU
// possible CPUs of a per-CPU map to image: one copy of image per CPU, each
// zero-padded to the kernel's 8-byte stride. It is the fallback for a kernel
// that rejects BPF_F_ALL_CPUS.
func percpuInitialValue(image []byte, numCPU int) []byte {
	stride := roundup(len(image), 8)
	value := make([]byte, percpuValueSize(uint32(len(image)), numCPU))
	for cpu := range numCPU {
		copy(value[cpu*stride:], image)
	}
	return value
}

// programFuncInfo encodes the .BTF.ext function records of prog's own
// instructions in the struct bpf_func_info layout BPF_PROG_LOAD expects.
// Clang records byte offsets from the section start and the kernel takes
// instruction indexes from the start of the loaded code, so each offset is
// divided by the instruction size and moved from prog's start in its section
// to subInsnOff, where prog's copy starts in the loaded code. The records are
// sorted; only the first record section of prog's ELF section is read, and
// the copy stops at the first record past prog. It returns nil when no
// record is inside prog.
func programFuncInfo(ext *btf.ExtSpec, prog *BpfProgram, subInsnOff int) []byte {
	for _, section := range ext.FuncInfos {
		if !progInSection(prog, section.Section) {
			continue
		}
		first, last := progExtRecords(prog, len(section.Records), func(i int) uint32 {
			return section.Records[i].InsnOff
		})
		var buf []byte
		for _, info := range section.Records[first:last] {
			rec := make([]byte, btf.FuncInfoMinSize)
			binary.NativeEndian.PutUint32(rec[bpfFuncInfoOffInsnOff:], progExtInsnOff(prog, info.InsnOff, subInsnOff))
			binary.NativeEndian.PutUint32(rec[bpfFuncInfoOffTypeID:], info.TypeID)
			buf = append(buf, rec...)
		}
		return buf
	}
	return nil
}

// programLineInfo encodes the .BTF.ext line records of prog's own
// instructions in the struct bpf_line_info layout BPF_PROG_LOAD expects, with
// the instruction offsets moved like programFuncInfo moves them. It returns
// nil when no record is inside prog.
func programLineInfo(ext *btf.ExtSpec, prog *BpfProgram, subInsnOff int) []byte {
	for _, section := range ext.LineInfos {
		if !progInSection(prog, section.Section) {
			continue
		}
		first, last := progExtRecords(prog, len(section.Records), func(i int) uint32 {
			return section.Records[i].InsnOff
		})
		var buf []byte
		for _, info := range section.Records[first:last] {
			rec := make([]byte, btf.LineInfoMinSize)
			binary.NativeEndian.PutUint32(rec[bpfLineInfoOffInsnOff:], progExtInsnOff(prog, info.InsnOff, subInsnOff))
			binary.NativeEndian.PutUint32(rec[bpfLineInfoOffFileNameOff:], info.FileNameOff)
			binary.NativeEndian.PutUint32(rec[bpfLineInfoOffLineOff:], info.LineOff)
			binary.NativeEndian.PutUint32(rec[bpfLineInfoOffLineCol:], info.LineCol)
			buf = append(buf, rec...)
		}
		return buf
	}
	return nil
}

// progExtRecords returns the range [first, last) of the sorted .BTF.ext
// records whose instruction is inside prog. byteOff returns record i's byte
// offset from the section start. The range is empty when no record is inside.
func progExtRecords(prog *BpfProgram, count int, byteOff func(int) uint32) (first, last int) {
	first = -1
	for i := 0; i < count; i++ {
		insnOff := int(byteOff(i) / bpfInsnLength)
		if insnOff < prog.secInsnOff {
			continue
		}
		if insnOff >= prog.secInsnOff+prog.secInsnCnt {
			break
		}
		if first < 0 {
			first = i
		}
		last = i + 1
	}
	if first < 0 {
		return 0, 0
	}
	return first, last
}

// progExtInsnOff turns a .BTF.ext record's byte offset in prog's section into
// the instruction index of the same instruction in the loaded code, where
// prog's copy starts at subInsnOff.
func progExtInsnOff(prog *BpfProgram, byteOff uint32, subInsnOff int) uint32 {
	return uint32(int(byteOff/bpfInsnLength) + subInsnOff - prog.secInsnOff)
}

// relocateData patches the map, global variable and extern references of
// code, whose relocations are at their offset in the loaded code. A map
// reference becomes a BPF_PSEUDO_MAP_FD load of the map descriptor. A global
// variable or .kconfig extern reference becomes a BPF_PSEUDO_MAP_VALUE load:
// the first immediate holds the map descriptor and the second the variable's
// offset in the map value. When code has callx, a global variable reference
// to a read-only data map with function pointers loads the program's own
// copy of the map instead, which newMap creates on first use, as
// funcPtrMapFD describes. A map or global variable reference to a map that
// the load skipped is poisoned, as poisonMapLdimm64 describes; any other map
// without a descriptor is an error. A .ksyms reference and a kernel function
// call take what the extern resolved to, as patchKsymLD64 and
// patchExternCall describe. The calls and the subprogram address loads were
// patched when the subprograms were appended; an address load must still
// carry BPF_PSEUDO_FUNC.
func relocateData(code *progCode, newMap funcPtrMapCreator) error {
	obj := code.prog.obj
	externs := obj.externs
	for i, r := range code.relocs {
		switch {
		case r.kind == relocCall:
		case r.kind == relocSubprogAddr:
			if decodeBpfInsn(code.insns[r.insnOff:]).Src != bpfPseudoFunc {
				return fmt.Errorf("prog '%s': relo #%d: bad insn", code.prog.name, i)
			}
		case r.kind == relocExternCall:
			patchExternCall(code.insns[r.insnOff:], r.extIdx, &externs[r.extIdx])
		case r.kind == relocExternLD64 && externs[r.extIdx].typ == extKsym:
			patchKsymLD64(code.insns[r.insnOff:], &externs[r.extIdx])
		case r.kind == relocData && r.m.autocreate && len(r.m.funcPtrs) > 0 && code.hasCallx:
			fd, err := funcPtrMapFD(code, r.m, newMap)
			if err != nil {
				return fmt.Errorf("prog '%s': relo #%d: can't create a copy of map '%s' with pointers to functions: %w",
					code.prog.name, i, BpfMapName(r.m), err)
			}
			patchDataReloc(code.insns[r.insnOff:], r.symOff, fd)
		case r.kind != relocExternLD64 && !r.m.autocreate:
			poisonMapLdimm64(code.insns[r.insnOff:], slices.Index(obj.maps, r.m))
		default:
			if r.m.fd < 0 {
				return fmt.Errorf("map %s has no descriptor", BpfMapName(r.m))
			}
			patchReloc(code.insns, r)
		}
	}
	return nil
}

// poisonMapLdimm64 replaces the ld_imm64 pair insn, which references the map
// at index mapIdx of the object's maps, with two identical helper calls with
// ID poisonLdimm64MapBase plus mapIdx. The map was not created, so the
// verifier must reject the reference only if it is reachable.
func poisonMapLdimm64(insn []byte, mapIdx int) {
	call := bpfInsn{Code: bpfJMP | bpfCall, Imm: int32(poisonLdimm64MapBase + mapIdx)}
	encodeBpfInsn(insn, call)
	encodeBpfInsn(insn[bpfInsnLength:], call)
}

// patchKsymLD64 rewrites the ld_imm64 pair insn that loads the .ksyms
// extern ext. A resolved typed extern becomes a BPF_PSEUDO_BTF_ID load of
// the kernel BTF ID, with the module BTF descriptor, or 0 for vmlinux, in
// the second immediate. A typeless extern, or an unresolved weak typed one,
// loads its kallsyms address as a 64-bit constant, 0 when it has none.
func patchKsymLD64(insn []byte, ext *externDesc) {
	if ext.ksym.typeID != 0 && ext.isSet {
		insn[1] = (insn[1] & 0x0f) | (bpfPseudoBtfID << 4)
		binary.NativeEndian.PutUint32(insn[4:], ext.ksym.kernelBtfID)
		binary.NativeEndian.PutUint32(insn[12:], uint32(ext.ksym.kernelBtfObjFD))
		return
	}
	binary.NativeEndian.PutUint32(insn[4:], uint32(ext.ksym.addr))
	binary.NativeEndian.PutUint32(insn[12:], uint32(ext.ksym.addr>>32))
}

// patchExternCall rewrites the call insn to the kernel function ext, the
// extern at index extIdx. A resolved call becomes a BPF_PSEUDO_KFUNC_CALL
// with the kernel BTF ID as the immediate and the module's fd array slot, 0
// for vmlinux, as the offset. An unresolved weak function is poisoned
// instead: the call becomes a helper call with ID poisonCallKfuncBase plus
// extIdx, which the verifier rejects only if the call is reachable.
func patchExternCall(insn []byte, extIdx int, ext *externDesc) {
	call := decodeBpfInsn(insn)
	call.Src = bpfPseudoKfuncCall
	if ext.isSet {
		call.Imm = int32(ext.ksym.kernelBtfID)
		call.Off = ext.ksym.btfFdIdx
	} else {
		call = bpfInsn{Code: bpfJMP | bpfCall, Imm: int32(poisonCallKfuncBase + extIdx)}
	}
	encodeBpfInsn(insn, call)
}

// patchReloc rewrites the ld_imm64 pair at r.insnOff. The source register is
// the high nibble of the second byte on the little-endian targets.
func patchReloc(insns []byte, r progReloc) {
	insn := insns[r.insnOff:]
	switch r.kind {
	case relocLD64:
		insn[1] = (insn[1] & 0x0f) | (bpfPseudoMapFD << 4)
		binary.NativeEndian.PutUint32(insn[4:], uint32(r.m.fd))
		binary.NativeEndian.PutUint32(insn[12:], 0)
	case relocData:
		patchDataReloc(insn, r.symOff+arenaDataOff(r.m), r.m.fd)
	case relocExternLD64:
		// The extern offset replaces the instruction immediate; it is
		// not added to it as for a global variable.
		binary.NativeEndian.PutUint32(insn[12:], r.symOff)
		insn[1] = (insn[1] & 0x0f) | (bpfPseudoMapValue << 4)
		binary.NativeEndian.PutUint32(insn[4:], uint32(r.m.fd))
	}
}

// patchDataReloc turns the ld_imm64 pair insn of a global variable reference
// into a BPF_PSEUDO_MAP_VALUE load from the map descriptor fd. The variable's
// offset, symOff, is added to the instruction's own immediate.
func patchDataReloc(insn []byte, symOff uint32, fd int) {
	imm := binary.NativeEndian.Uint32(insn[4:])
	binary.NativeEndian.PutUint32(insn[12:], imm+symOff)
	insn[1] = (insn[1] & 0x0f) | (bpfPseudoMapValue << 4)
	binary.NativeEndian.PutUint32(insn[4:], uint32(fd))
}

// relocKind is what a program relocation patches.
type relocKind int

const (
	// relocLD64 loads a map descriptor.
	relocLD64 relocKind = iota
	// relocData loads the address of a global variable inside its map.
	relocData
	// relocExternLD64 loads the address of a .kconfig extern inside the
	// .kconfig map, or what a .ksyms extern resolved to.
	relocExternLD64
	// relocExternCall calls a kernel function, a .ksyms extern.
	relocExternCall
	// relocCall calls a .text subprogram.
	relocCall
	// relocSubprogAddr loads the address of a .text subprogram, such as a
	// callback passed to a helper.
	relocSubprogAddr
)

// progReloc is one resolved program relocation. insnOff is the byte offset of
// the call or ld_imm64 instruction; symOff is the symbol value added to the
// instruction's own immediate for a global data relocation, the extern's
// offset in the .kconfig map value, or the symbol value of a subprogram call
// or address load. extIdx is the index of an extern relocation's extern in
// the object's sorted externs.
type progReloc struct {
	kind    relocKind
	insnOff int
	m       *BpfMap
	symOff  uint32
	extIdx  int
}

// recordReloc resolves one ELF relocation of program p against obj's maps and
// subprograms. The relocated instruction must be a call or an ld_imm64.
// A symbol in the .addr_space.1 section is a global __arena variable, in the
// object's ARENA map at the symbol value.
//
// An extern symbol refers to an extern: a call to a kernel function, or a
// load of an extern variable or function address; a .kconfig extern lives
// in the .kconfig map at its extern offset. A call refers to a .text
// subprogram, and so does an ld_imm64 against a .text function or the .text
// section symbol. A symbol in .maps names a map. A symbol in a data section
// refers to that section's internal map; the symbol value, zero for a section
// symbol, is the variable offset, and the instruction immediate carries any
// extra offset.
func recordReloc(obj *BpfObject, p *BpfProgram, rel elf.Reloc, insns []byte) (progReloc, error) {
	off := int(rel.Offset)
	if off < 0 || off%bpfInsnLength != 0 || off+bpfInsnLength > len(insns) {
		return progReloc{}, fmt.Errorf("prog '%s': relocation at %d is out of range", p.name, off)
	}
	insn := decodeBpfInsn(insns[off:])
	isCall := isCallInsn(insn)
	if !isCall && insn.Code != bpfLD|bpfImm|bpfSizeDW {
		return progReloc{}, fmt.Errorf("prog '%s': invalid relo against '%s' for insns[%d].code 0x%x",
			p.name, rel.Symbol, off/bpfInsnLength, insn.Code)
	}
	if !isCall && off+2*bpfInsnLength > len(insns) {
		return progReloc{}, fmt.Errorf("prog '%s': relocation at %d is out of range", p.name, off)
	}
	if obj.elf == nil || int(rel.SymbolIndex) >= len(obj.elf.Symbols) {
		return progReloc{}, fmt.Errorf("prog '%s': symbol #%d not found", p.name, rel.SymbolIndex)
	}

	sym := obj.elf.Symbols[rel.SymbolIndex]
	if symIsExtern(sym) {
		return recordExternReloc(obj, p, rel, isCall, off)
	}
	symName := sym.Name
	if sym.Type == elf.STT_SECTION && symName == "" {
		symName = sym.Section
	}
	if isCall {
		return recordCallReloc(obj, p, insn, sym, symName, off)
	}
	shndx := int(sym.SectionIndex)
	if shndx == 0 || sym.SectionIndex >= elf.SHN_LORESERVE || shndx >= len(obj.elf.Sections) {
		//lint:ignore ST1005 the message mirrors libbpf's, which ends in "?.."
		return progReloc{}, fmt.Errorf("prog '%s': invalid relo against '%s' in special section 0x%x; forgot to initialize global var?..",
			p.name, symName, shndx)
	}
	if symIsSubprog(sym, obj.textShndx) {
		return recordSubprogAddrReloc(p, insn, sym, symName, off)
	}
	if obj.arenaLayout.isArenaSection(shndx) {
		if obj.arenaMap == nil {
			return progReloc{}, errors.New(arenaRelocMessage(p, off/bpfInsnLength))
		}
		symOff := uint32(sym.Value)
		if shndx == obj.arenaLayout.bssShndx {
			symOff += uint32(obj.arenaLayout.bssOff)
		}
		return progReloc{kind: relocData, insnOff: off, m: obj.arenaMap, symOff: symOff}, nil
	}

	sec := &obj.elf.Sections[shndx]
	typ := dataSectionType(sec)
	if typ == libbpfMapUnspec {
		if sec.Name != mapsSec {
			return progReloc{}, fmt.Errorf("prog '%s': bad map relo against '%s' in section '%s'", p.name, symName, sec.Name)
		}
		m := findMapBySymbol(obj, rel.Symbol)
		if m == nil {
			return progReloc{}, fmt.Errorf("map %s not found", rel.Symbol)
		}
		return progReloc{kind: relocLD64, insnOff: off, m: m}, nil
	}

	for _, m := range obj.maps {
		if m.libbpfType == typ && m.secIdx == shndx {
			return progReloc{kind: relocData, insnOff: off, m: m, symOff: uint32(sym.Value)}, nil
		}
	}
	return progReloc{}, fmt.Errorf("prog '%s': data relo failed to find map for section '%s'", p.name, sec.Name)
}

// recordCallReloc resolves the relocation of a BPF_PSEUDO_CALL instruction.
// The target must be a function in .text at an instruction boundary: a
// global function through its own symbol, or a static one through the
// section symbol with the function offset in the instruction immediate.
func recordCallReloc(obj *BpfObject, p *BpfProgram, insn bpfInsn, sym elf.Symbol, symName string, insnOff int) (progReloc, error) {
	if insn.Src != bpfPseudoCall {
		return progReloc{}, fmt.Errorf("prog '%s': incorrect bpf_call opcode", p.name)
	}
	shndx := int(sym.SectionIndex)
	if shndx == 0 || shndx != obj.textShndx {
		secName := ""
		if shndx < len(obj.elf.Sections) {
			secName = obj.elf.Sections[shndx].Name
		}
		return progReloc{}, fmt.Errorf("prog '%s': bad call relo against '%s' in section '%s'", p.name, symName, secName)
	}
	if sym.Value%bpfInsnLength != 0 {
		return progReloc{}, fmt.Errorf("prog '%s': bad call relo against '%s' at offset %d", p.name, symName, sym.Value)
	}
	return progReloc{kind: relocCall, insnOff: insnOff, symOff: uint32(sym.Value)}, nil
}

// recordSubprogAddrReloc resolves an ld_imm64 that loads the address of a
// .text function. A global function's symbol value is its offset and the
// immediate is 0; a static function's relocation is against the section
// symbol and the immediate is its offset.
func recordSubprogAddrReloc(p *BpfProgram, insn bpfInsn, sym elf.Symbol, symName string, insnOff int) (progReloc, error) {
	if sym.Value%bpfInsnLength != 0 || insn.Imm%bpfInsnLength != 0 {
		return progReloc{}, fmt.Errorf("prog '%s': bad subprog addr relo against '%s' at offset %d+%d",
			p.name, symName, sym.Value, insn.Imm)
	}
	return progReloc{kind: relocSubprogAddr, insnOff: insnOff, symOff: uint32(sym.Value)}, nil
}

// recordExternReloc resolves a relocation against the extern ELF symbol of
// rel. A call is a kernel function call; any other reference is an ld_imm64
// of the extern, which for a .kconfig extern loads from the .kconfig map.
func recordExternReloc(obj *BpfObject, p *BpfProgram, rel elf.Reloc, isCall bool, insnOff int) (progReloc, error) {
	extIdx := findExternIdxBySymIdx(obj.externs, int(rel.SymbolIndex))
	if extIdx < 0 {
		return progReloc{}, fmt.Errorf("prog '%s': extern relo failed to find extern for '%s' (%d)",
			p.name, rel.Symbol, rel.SymbolIndex)
	}
	r := progReloc{kind: relocExternLD64, insnOff: insnOff, extIdx: extIdx}
	if isCall {
		r.kind = relocExternCall
		return r, nil
	}

	ext := &obj.externs[extIdx]
	if ext.typ == extKcfg {
		if obj.kconfigMap == nil {
			return progReloc{}, fmt.Errorf("prog '%s': extern '%s' has no .kconfig map", p.name, ext.name)
		}
		r.m = obj.kconfigMap
		r.symOff = uint32(ext.kcfg.dataOff)
	}
	return r, nil
}
