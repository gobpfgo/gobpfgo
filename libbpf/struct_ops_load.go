// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: find_struct_ops_kern_types, bpf_map__init_kern_struct_ops, bpf_object__init_kern_struct_ops_maps, is_valid_st_ops_program, bpf_object_adjust_struct_ops_autoload, bpf_map_prepare_vdata, bpf_object_prepare_struct_ops, libbpf_is_mem_zeroed, bpf_map__attach_struct_ops, bpf_link__detach_struct_ops, struct bpf_link_struct_ops

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// structOpsValuePrefix starts the name of the kernel's value type around a
// struct_ops struct: bpf_struct_ops_tcp_congestion_ops holds a struct
// tcp_congestion_ops.
const structOpsValuePrefix = "bpf_struct_ops_"

// The longest struct name and value type name the kernel types are looked
// up by. libbpf formats them into buffers of 192 and 256 bytes.
const (
	structOpsTypeNameMax  = 191
	structOpsValueNameMax = 255
)

// structOpsKernTypes is where a struct_ops struct lives in the kernel: spec
// is the vmlinux BTF, or the BTF of the module mod, in which typ, the
// struct typeID, and vtype, its value type vtypeID, were found, and
// dataMember is the member of vtype that holds typ.
type structOpsKernTypes struct {
	spec       *btf.Spec
	mod        *moduleBTF
	typ        *btf.Type
	typeID     uint32
	vtype      *btf.Type
	vtypeID    uint32
	dataMember *btf.Member
}

// structOpsLoadError returns a load error of the struct_ops maps.
func structOpsLoadError(errno unix.Errno, format string, args ...any) error {
	return &Error{Op: "bpf_object__load", Errno: errno, Log: fmt.Sprintf(format, args...)}
}

// truncateName cuts name to at most max bytes.
func truncateName(name string, max int) string {
	if len(name) > max {
		return name[:max]
	}
	return name
}

// findStructOpsKernTypes finds the kernel types of the local struct
// tnameRaw, whose name may carry a ___flavor suffix: the value type
// bpf_struct_ops_<name>, in vmlinux or else in the first module that defines
// it among its own types, then the struct <name> in the same BTF, vmlinux
// types included for a module, and the value type's member of that struct.
// A missing value type is ESRCH, a missing struct ENOENT and a value type
// without the struct EINVAL; an error reading the module BTFs is returned.
func findStructOpsKernTypes(obj *BpfObject, tnameRaw string) (*structOpsKernTypes, error) {
	tname := truncateName(tnameRaw[:bpfCoreEssentialNameLen(tnameRaw)], structOpsTypeNameMax)
	stname := truncateName(structOpsValuePrefix+tname, structOpsValueNameMax)

	vtypeID, spec, mod, err := findKsymBtfID(obj, stname, btf.KindStruct)
	if err != nil {
		return nil, structOpsLoadError(errnoFromError(err), "struct_ops init_kern: struct %s is not found in kernel BTF", stname)
	}
	vtype, err := spec.TypeByID(vtypeID)
	if err != nil {
		return nil, structOpsLoadError(unix.EINVAL, "struct_ops init_kern: %v", err)
	}

	typeID := findByNameKind(spec, 1, tname, btf.KindStruct)
	if typeID == 0 {
		return nil, structOpsLoadError(unix.ENOENT, "struct_ops init_kern: struct %s is not found in kernel BTF", tname)
	}
	typ, err := spec.TypeByID(typeID)
	if err != nil {
		return nil, structOpsLoadError(unix.EINVAL, "struct_ops init_kern: %v", err)
	}

	for i := range vtype.Members {
		if vtype.Members[i].Type == typeID {
			return &structOpsKernTypes{
				spec: spec, mod: mod,
				typ: typ, typeID: typeID,
				vtype: vtype, vtypeID: vtypeID,
				dataMember: &vtype.Members[i],
			}, nil
		}
	}
	return nil, structOpsLoadError(unix.EINVAL, "struct_ops init_kern: struct %s data is not found in struct %s", tname, stname)
}

// initKernStructOpsMaps builds the kernel value of every struct_ops map
// the load creates, as initKernStructOps describes.
func initKernStructOpsMaps(obj *BpfObject) error {
	for _, m := range obj.maps {
		if !bpfMapIsStructOps(m) || !m.autocreate {
			continue
		}
		if err := initKernStructOps(obj, m); err != nil {
			return err
		}
	}
	return nil
}

// initKernStructOps resolves the struct_ops map m against the kernel BTF and
// builds its kernel value: the map takes the kernel value type's id, its
// module BTF descriptor or -1 for vmlinux, and its size as the value size;
// each member of the local struct is matched by name with the kernel's
// struct and copied to the kernel member's offset, and each function
// pointer member with a program records where the program's descriptor
// goes. The program gets the kernel struct as its attach BTF type, the
// member's index as its expected attach type and, for a module, the
// module's BTF object, unless an earlier map gave it those already.
//
// A local or kernel bitfield, a member the kernel lacks that the local value
// sets, a member of another kind or size than the kernel's, a function
// pointer the kernel declares as a data pointer and a pointer that does not
// refer to a struct_ops program fail with ENOTSUP; a program used for
// another kernel struct or another member than before fails with EINVAL. A
// member the kernel lacks and the local value leaves zero is skipped. A
// struct_ops map defined in .maps has no local value and fails with EINVAL.
func initKernStructOps(obj *BpfObject, m *BpfMap) error {
	st := m.stOps
	if st == nil {
		return structOpsLoadError(unix.EINVAL, "struct_ops init_kern %s: map has no struct_ops section", m.name)
	}
	t, err := obj.btf.TypeByID(st.typeID)
	if err != nil {
		return structOpsLoadError(unix.EINVAL, "struct_ops init_kern %s: %v", m.name, err)
	}
	kern, err := findStructOpsKernTypes(obj, t.Name)
	if err != nil {
		return err
	}

	m.modBTFFD = -1
	if kern.mod != nil {
		m.modBTFFD = kern.mod.fd
	}
	m.valueSize = kern.vtype.SizeOrType
	m.btfVmlinuxValueTypeID = kern.vtypeID
	st.kernVData = make([]byte, kern.vtype.SizeOrType)

	kernDataOff := kern.dataMember.Offset / 8
	for i := range t.Members {
		if err := initKernStructOpsMember(obj, m, &t.Members[i], i, kern, kernDataOff); err != nil {
			return err
		}
	}
	return nil
}

// initKernStructOpsMember fills the kernel value of m for member, at index
// idx of the local struct; the kernel's struct starts at kernDataOff in the
// kernel value. See initKernStructOps.
func initKernStructOpsMember(obj *BpfObject, m *BpfMap, member *btf.Member, idx int, kern *structOpsKernTypes, kernDataOff uint32) error {
	st := m.stOps
	if member.BitfieldSize != 0 {
		return structOpsLoadError(unix.ENOTSUP, "struct_ops init_kern %s: local bitfield %s is not supported", m.name, member.Name)
	}
	moff := member.Offset / 8
	msize, err := obj.btf.SizeOf(member.Type)
	if err != nil || uint64(moff)+uint64(msize) > uint64(len(st.data)) {
		return structOpsLoadError(unix.EINVAL, "struct_ops init_kern %s: failed to resolve the size of member %s", m.name, member.Name)
	}
	mdata := st.data[moff : moff+msize]

	kidx := findMemberByName(kern.typ, member.Name)
	if kidx < 0 {
		if st.progs[idx] != nil || !isMemZeroed(mdata) {
			return structOpsLoadError(unix.ENOTSUP, "struct_ops init_kern %s: Cannot find member %s in kernel BTF", m.name, member.Name)
		}
		// The kernel lacks the member and the value leaves it zero.
		return nil
	}
	kmember := &kern.typ.Members[kidx]
	if kmember.BitfieldSize != 0 {
		return structOpsLoadError(unix.ENOTSUP, "struct_ops init_kern %s: bitfield %s is not supported", m.name, member.Name)
	}
	kernMoff := kmember.Offset / 8

	mtype, _ := skipModsAndTypedefs(obj.btf, member.Type)
	kmtype, kmtypeID := skipModsAndTypedefs(kern.spec, kmember.Type)
	if mtype == nil || kmtype == nil {
		return structOpsLoadError(unix.EINVAL, "struct_ops init_kern %s: failed to resolve the type of member %s", m.name, member.Name)
	}
	if mtype.Kind != kmtype.Kind {
		return structOpsLoadError(unix.ENOTSUP, "struct_ops init_kern %s: Unmatched member type %s %d != %d(kernel)",
			m.name, member.Name, mtype.Kind, kmtype.Kind)
	}
	if mtype.Kind == btf.KindPtr {
		return initKernStructOpsFuncPtr(m, member, idx, kern, kmtype, uint32(kidx), kernDataOff+kernMoff, mdata)
	}

	kmsize, err := kern.spec.SizeOf(kmtypeID)
	if err != nil || kmsize != msize || uint64(kernDataOff)+uint64(kernMoff)+uint64(msize) > uint64(len(st.kernVData)) {
		return structOpsLoadError(unix.ENOTSUP, "struct_ops init_kern %s: Error in size of member %s: %d != %d(kernel)",
			m.name, member.Name, msize, kmsize)
	}
	copy(st.kernVData[kernDataOff+kernMoff:], mdata)
	return nil
}

// initKernStructOpsFuncPtr handles a pointer member of m, at index idx of
// the local struct, whose kernel member kidx, of pointer type kmtype, sits
// at kernOff in the kernel value. A member without a program must be zero
// and stays zero; one with a program records kernOff for the program's
// descriptor and sets or checks the program's attach type. See
// initKernStructOps.
func initKernStructOpsFuncPtr(m *BpfMap, member *btf.Member, idx int, kern *structOpsKernTypes, kmtype *btf.Type, kidx, kernOff uint32, mdata []byte) error {
	st := m.stOps
	prog := st.progs[idx]
	if prog == nil {
		if !isMemZeroed(mdata) {
			return structOpsLoadError(unix.ENOTSUP, "struct_ops init_kern %s: member %s is not a struct_ops program", m.name, member.Name)
		}
		return nil
	}
	if prog.progType != BPF_PROG_TYPE_STRUCT_OPS {
		return structOpsLoadError(unix.ENOTSUP, "struct_ops init_kern %s: member %s is not a struct_ops program", m.name, member.Name)
	}
	if proto, _ := skipModsAndTypedefs(kern.spec, kmtype.SizeOrType); proto == nil || proto.Kind != btf.KindFuncProto {
		return structOpsLoadError(unix.ENOTSUP, "struct_ops init_kern %s: kernel member %s is not a func ptr", m.name, member.Name)
	}
	// Kernel BTF whose member lies past its value type would make the
	// descriptor write overrun the kernel value.
	if uint64(kernOff)+8 > uint64(len(st.kernVData)) {
		return structOpsLoadError(unix.EINVAL, "struct_ops init_kern %s: kernel member %s is beyond the kernel value", m.name, member.Name)
	}

	if kern.mod != nil {
		prog.attachBTFObjFD = kern.mod.fd
	}
	if prog.attachBTFID == 0 {
		prog.attachBTFID = kern.typeID
		prog.expectedAttachType = BpfAttachType(kidx)
	}
	// A program can serve several struct_ops maps, for the same member of
	// the same kernel struct only.
	if prog.attachBTFID != kern.typeID {
		return structOpsLoadError(unix.EINVAL, "struct_ops init_kern %s func ptr %s: invalid reuse of prog %s in sec %s with type %d: attach_btf_id %d != kern_type_id %d",
			m.name, member.Name, prog.name, prog.sectionName, prog.progType, prog.attachBTFID, kern.typeID)
	}
	if prog.expectedAttachType != BpfAttachType(kidx) {
		return structOpsLoadError(unix.EINVAL, "struct_ops init_kern %s func ptr %s: invalid reuse of prog %s in sec %s with type %d: expected_attach_type %d != kern_member_idx %d",
			m.name, member.Name, prog.name, prog.sectionName, prog.progType, prog.expectedAttachType, kidx)
	}
	st.kernFuncOff[idx] = kernOff
	return nil
}

// isMemZeroed reports whether every byte of b is zero.
func isMemZeroed(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// adjustStructOpsAutoload decides whether each struct_ops program that a
// struct_ops map refers to is loaded: it is when one of those maps is
// created, and it is turned off when none is, whatever its load strategy
// was. A program no map refers to and a MANUAL program keep their load
// strategy.
func adjustStructOpsAutoload(obj *BpfObject) {
	for _, p := range obj.programs {
		if p.progType != BPF_PROG_TYPE_STRUCT_OPS || p.loadStrategy == BPF_PROG_LOAD_STRATEGY_MANUAL {
			continue
		}
		useCnt, shouldLoad := structOpsProgUses(obj, p)
		if useCnt == 0 {
			continue
		}
		p.loadStrategy = BPF_PROG_LOAD_STRATEGY_DISABLED
		if shouldLoad {
			p.loadStrategy = BPF_PROG_LOAD_STRATEGY_AUTO
		}
	}
}

// structOpsProgUses counts the struct_ops map members that refer to p and
// reports whether one of their maps is created.
func structOpsProgUses(obj *BpfObject, p *BpfProgram) (useCnt int, created bool) {
	for _, m := range obj.maps {
		if !bpfMapIsStructOps(m) || m.stOps == nil {
			continue
		}
		for _, slot := range m.stOps.progs {
			if slot != p {
				continue
			}
			useCnt++
			created = created || m.autocreate
		}
	}
	return useCnt, created
}

// prepareStructOps writes the descriptor of each loaded program into the
// kernel value of every struct_ops map the load created, at the offset of
// the member that refers to it, as a 64-bit value. A MANUAL program that is
// not loaded fails with EINVAL: the programs of a struct_ops map load
// together.
func prepareStructOps(obj *BpfObject) error {
	for _, m := range obj.maps {
		if !bpfMapIsStructOps(m) || !m.autocreate || m.stOps == nil {
			continue
		}
		for i, p := range m.stOps.progs {
			if p == nil {
				continue
			}
			if p.loadStrategy == BPF_PROG_LOAD_STRATEGY_MANUAL && p.fd < 0 {
				return structOpsLoadError(unix.EINVAL, "map '%s': struct_ops member prog '%s' is MANUAL but not loaded", m.name, p.name)
			}
			// libbpf writes bpf_program__fd, which is -ENOENT for a
			// program without a descriptor.
			fd := int64(p.fd)
			if fd < 0 {
				fd = -int64(unix.ENOENT)
			}
			binary.NativeEndian.PutUint64(m.stOps.kernVData[m.stOps.kernFuncOff[i]:], uint64(fd))
		}
	}
	return nil
}

// structOpsLink is what a struct_ops map's link holds besides its
// descriptor: mapFD is the map's descriptor when the link is a
// BPF_STRUCT_OPS link, and -1 when the map has no BPF_F_LINK and the link
// is the map itself, registered through its value.
type structOpsLink struct {
	mapFD int
}

// detach unregisters the struct_ops map of the link whose descriptor is fd:
// it closes a BPF link, or deletes the value of a map without BPF_F_LINK,
// whose descriptor stays the object's.
func (l *structOpsLink) detach(fd int) error {
	if l.mapFD < 0 {
		return sys.MapDeleteElem(fd, make([]byte, internalMapKeySize), 0)
	}
	return unix.Close(fd)
}

// BpfMapAttachStructOps registers the struct_ops map m, which BpfObjectLoad
// created, with the kernel: it writes the map's kernel value, with the
// descriptors of its programs, and for a map of a .struct_ops.link section,
// which has BPF_F_LINK, creates a BPF_STRUCT_OPS link, which registers the
// map. For such a map a value set by an earlier attach stays, as the kernel
// does not change it and refuses the write with EBUSY. A map of a
// .struct_ops section is registered by the write itself, and the returned
// link is the map: BpfLinkFD returns the map's descriptor.
//
// BpfLinkDestroy, or BpfLinkDetach, unregisters it: it closes the BPF link,
// or deletes the value of a map without BPF_F_LINK. That needs the map's
// descriptor, so the object must stay open until then. A registration
// without a BPF link outlives the process, a link does not.
//
// It returns EINVAL for a nil map, a map that is not struct_ops and a map
// without a descriptor, after a failed load or BpfObjectClose. A map before
// the load, or one the load did not create, has its placeholder descriptor
// but no kernel value, and its write fails with EINVAL as well. Otherwise it
// returns the kernel's errno when the write or the link creation fails.
func BpfMapAttachStructOps(m *BpfMap) (*BpfLink, error) {
	const op = "bpf_map__attach_struct_ops"

	if m == nil {
		return nil, &Error{Op: op, Errno: unix.EINVAL}
	}
	if !bpfMapIsStructOps(m) || m.stOps == nil {
		return nil, &Error{Op: op, Errno: unix.EINVAL, Log: fmt.Sprintf("map '%s': can't attach non-struct_ops map", m.name)}
	}
	if m.fd < 0 {
		return nil, &Error{Op: op, Errno: unix.EINVAL, Log: fmt.Sprintf("map '%s': can't attach BPF map without FD (was it created?)", m.name)}
	}

	hasLink := m.mapFlags&BPF_F_LINK != 0
	err := sys.MapUpdateElem(m.fd, make([]byte, internalMapKeySize), m.stOps.kernVData, 0)
	if err != nil && (!hasLink || !errors.Is(err, unix.EBUSY)) {
		return nil, &Error{Op: op, Errno: errnoFromError(err), Log: fmt.Sprintf("map '%s': failed to update the struct_ops value", m.name)}
	}
	if !hasLink {
		return &BpfLink{fd: m.fd, perfFD: -1, structOps: &structOpsLink{mapFD: -1}}, nil
	}

	fd, err := sys.LinkCreate(&sys.LinkCreateAttr{ProgFD: uint32(m.fd), AttachType: uint32(BPF_STRUCT_OPS)}, nil)
	if err != nil {
		return nil, &Error{Op: op, Errno: errnoFromError(err), Log: fmt.Sprintf("map '%s': failed to create a struct_ops link", m.name)}
	}
	return &BpfLink{fd: fd, perfFD: -1, structOps: &structOpsLink{mapFD: m.fd}}, nil
}
