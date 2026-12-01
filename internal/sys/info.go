// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/bpf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: bpf_obj_get_info_by_fd, bpf_map_get_info_by_fd, bpf_prog_get_info_by_fd

//go:build linux && (amd64 || arm64)

package sys

import (
	"bytes"
	"encoding/binary"
	"runtime"
)

// ObjInfoAttrSize is offsetofend(union bpf_attr, info) on 64-bit Linux.
const ObjInfoAttrSize = 16

// Offsets inside union bpf_attr for BPF_OBJ_GET_INFO_BY_FD.
const (
	objInfoOffBpfFD   = 0
	objInfoOffInfoLen = 4
	objInfoOffInfo    = 8
)

// ObjInfoAttr is the BPF_OBJ_GET_INFO_BY_FD view of union bpf_attr.
type ObjInfoAttr struct {
	BpfFD   uint32
	InfoLen uint32
	Info    uint64
}

// Marshal returns the bytes for bpf(BPF_OBJ_GET_INFO_BY_FD, ...).
func (a *ObjInfoAttr) Marshal() []byte {
	buf := make([]byte, ObjInfoAttrSize)

	binary.NativeEndian.PutUint32(buf[objInfoOffBpfFD:], a.BpfFD)
	binary.NativeEndian.PutUint32(buf[objInfoOffInfoLen:], a.InfoLen)
	binary.NativeEndian.PutUint64(buf[objInfoOffInfo:], a.Info)

	return buf
}

func objInfoFieldLayout() []fieldLayout {
	return []fieldLayout{
		{"bpf_fd", objInfoOffBpfFD, 4},
		{"info_len", objInfoOffInfoLen, 4},
		{"info", objInfoOffInfo, 8},
	}
}

// MapInfoSize is sizeof(struct bpf_map_info).
const MapInfoSize = 104

// Offsets in struct bpf_map_info for the fields this port reads or sets.
const (
	mapInfoOffType                  = 0
	mapInfoOffID                    = 4
	mapInfoOffKeySize               = 8
	mapInfoOffValueSize             = 12
	mapInfoOffMaxEntries            = 16
	mapInfoOffMapFlags              = 20
	mapInfoOffName                  = 24
	mapInfoOffIfindex               = 40
	mapInfoOffBtfVmlinuxValueTypeID = 44
	mapInfoOffNetnsDev              = 48
	mapInfoOffNetnsIno              = 56
	mapInfoOffBtfID                 = 64
	mapInfoOffBtfKeyTypeID          = 68
	mapInfoOffBtfValueTypeID        = 72
	mapInfoOffBtfVmlinuxID          = 76
	mapInfoOffMapExtra              = 80
	mapInfoOffHash                  = 88
	mapInfoOffHashSize              = 96
)

// MapHashSize is the size of a map's hash, the kernel's SHA256_DIGEST_SIZE,
// the only hash_size it takes.
const MapHashSize = 32

// mapInfoHashEnd is offsetofend(struct bpf_map_info, hash_size). A kernel
// that copies less of the struct has no map hash.
const mapInfoHashEnd = mapInfoOffHashSize + 4

// MapInfo is the map metadata returned by BPF_OBJ_GET_INFO_BY_FD, every
// scalar field of struct bpf_map_info.
//
// Ifindex, NetnsDev and NetnsIno name the device and network namespace of
// a map offloaded to a device, and are 0 for other maps. BtfID is the id of
// the BTF object the map was created with, and BtfKeyTypeID and
// BtfValueTypeID its key and value types there; all three are 0 for a map
// created without BTF. BtfVmlinuxValueTypeID is the kernel BTF type of a
// struct_ops map's value and BtfVmlinuxID the id of the kernel BTF object
// that holds it, vmlinux or a module; both are 0 for other maps, and
// BtfVmlinuxID is 0 on a kernel older than 6.9, which does not report it.
// MapExtra is the map_extra the map was created with, and 0 on a kernel
// older than 5.16, which does not report it.
//
// Hash is the SHA-256 hash the kernel computes over a frozen array map's
// values, MapHashSize bytes, from MapInfoWithHashByFD, and nil when the
// kernel gives none or the call was MapInfoByFD, which asks for none.
type MapInfo struct {
	Type                  uint32
	ID                    uint32
	KeySize               uint32
	ValueSize             uint32
	MaxEntries            uint32
	MapFlags              uint32
	Name                  string
	Ifindex               uint32
	BtfVmlinuxValueTypeID uint32
	NetnsDev              uint64
	NetnsIno              uint64
	BtfID                 uint32
	BtfKeyTypeID          uint32
	BtfValueTypeID        uint32
	BtfVmlinuxID          uint32
	MapExtra              uint64
	Hash                  []byte
}

func mapInfoFieldLayout() []fieldLayout {
	return []fieldLayout{
		{"type", mapInfoOffType, 4},
		{"id", mapInfoOffID, 4},
		{"key_size", mapInfoOffKeySize, 4},
		{"value_size", mapInfoOffValueSize, 4},
		{"max_entries", mapInfoOffMaxEntries, 4},
		{"map_flags", mapInfoOffMapFlags, 4},
		{"name", mapInfoOffName, BPF_OBJ_NAME_LEN},
		{"ifindex", mapInfoOffIfindex, 4},
		{"btf_vmlinux_value_type_id", mapInfoOffBtfVmlinuxValueTypeID, 4},
		{"netns_dev", mapInfoOffNetnsDev, 8},
		{"netns_ino", mapInfoOffNetnsIno, 8},
		{"btf_id", mapInfoOffBtfID, 4},
		{"btf_key_type_id", mapInfoOffBtfKeyTypeID, 4},
		{"btf_value_type_id", mapInfoOffBtfValueTypeID, 4},
		{"btf_vmlinux_id", mapInfoOffBtfVmlinuxID, 4},
		{"map_extra", mapInfoOffMapExtra, 8},
		{"hash", mapInfoOffHash, 8},
		{"hash_size", mapInfoOffHashSize, 4},
	}
}

// decodeMapInfo decodes the scalar fields of a filled struct bpf_map_info
// of MapInfoSize bytes. The hash pointer and size are the caller's request,
// which the kernel copies back, so they are not decoded.
func decodeMapInfo(info []byte) *MapInfo {
	return &MapInfo{
		Type:                  binary.NativeEndian.Uint32(info[mapInfoOffType:]),
		ID:                    binary.NativeEndian.Uint32(info[mapInfoOffID:]),
		KeySize:               binary.NativeEndian.Uint32(info[mapInfoOffKeySize:]),
		ValueSize:             binary.NativeEndian.Uint32(info[mapInfoOffValueSize:]),
		MaxEntries:            binary.NativeEndian.Uint32(info[mapInfoOffMaxEntries:]),
		MapFlags:              binary.NativeEndian.Uint32(info[mapInfoOffMapFlags:]),
		Name:                  cString(info, mapInfoOffName, BPF_OBJ_NAME_LEN),
		Ifindex:               binary.NativeEndian.Uint32(info[mapInfoOffIfindex:]),
		BtfVmlinuxValueTypeID: binary.NativeEndian.Uint32(info[mapInfoOffBtfVmlinuxValueTypeID:]),
		NetnsDev:              binary.NativeEndian.Uint64(info[mapInfoOffNetnsDev:]),
		NetnsIno:              binary.NativeEndian.Uint64(info[mapInfoOffNetnsIno:]),
		BtfID:                 binary.NativeEndian.Uint32(info[mapInfoOffBtfID:]),
		BtfKeyTypeID:          binary.NativeEndian.Uint32(info[mapInfoOffBtfKeyTypeID:]),
		BtfValueTypeID:        binary.NativeEndian.Uint32(info[mapInfoOffBtfValueTypeID:]),
		BtfVmlinuxID:          binary.NativeEndian.Uint32(info[mapInfoOffBtfVmlinuxID:]),
		MapExtra:              binary.NativeEndian.Uint64(info[mapInfoOffMapExtra:]),
	}
}

// ProgInfoSize is sizeof(struct bpf_prog_info).
const ProgInfoSize = 232

// Offsets in struct bpf_prog_info for the fields this port reads.
const (
	progInfoOffType                 = 0
	progInfoOffID                   = 4
	progInfoOffJitedProgLen         = 16
	progInfoOffXlatedProgLen        = 20
	progInfoOffNrMapIDs             = 52
	progInfoOffMapIDs               = 56
	progInfoOffName                 = 64
	progInfoOffNrJitedKsyms         = 104
	progInfoOffNrJitedFuncLens      = 108
	progInfoOffJitedKsyms           = 112
	progInfoOffJitedFuncLens        = 120
	progInfoOffBtfID                = 128
	progInfoOffNrLineInfo           = 148
	progInfoOffLineInfo             = 152
	progInfoOffJitedLineInfo        = 160
	progInfoOffNrJitedLineInfo      = 168
	progInfoOffLineInfoRecSize      = 172
	progInfoOffJitedLineInfoRecSize = 176
	progInfoOffAttachBtfObjID       = 220
	progInfoOffAttachBtfID          = 224
)

// ProgInfo is the program metadata returned by BPF_OBJ_GET_INFO_BY_FD.
//
// BtfID is the id of the program's BTF object, or 0 for a program loaded
// without BTF. MapIDs holds the ids of the NrMapIDs maps the program uses,
// those its instructions refer to and those bound through a continuous fd
// array.
//
// LineInfo holds NrLineInfo records of LineInfoRecSize bytes in the struct
// bpf_line_info layout. JitedLineInfo holds NrJitedLineInfo records of
// JitedLineInfoRecSize bytes, each starting with the jited address of the
// matching line record. JitedKsyms and JitedFuncLens hold the start address
// and the length of each jited function. An array is nil when its count is
// zero or the kernel did not copy it.
//
// AttachBtfObjID and AttachBtfID are the kernel BTF object and type the
// program was loaded against, such as a struct_ops program's struct; both
// are 0 for a program loaded without an attach BTF type.
type ProgInfo struct {
	Type                 uint32
	ID                   uint32
	JitedProgLen         uint32
	XlatedProgLen        uint32
	NrMapIDs             uint32
	MapIDs               []uint32
	BtfID                uint32
	Name                 string
	NrJitedKsyms         uint32
	NrJitedFuncLens      uint32
	JitedKsyms           []uint64
	JitedFuncLens        []uint32
	NrLineInfo           uint32
	LineInfo             []byte
	JitedLineInfo        []byte
	NrJitedLineInfo      uint32
	LineInfoRecSize      uint32
	JitedLineInfoRecSize uint32
	AttachBtfObjID       uint32
	AttachBtfID          uint32
}

func progInfoFieldLayout() []fieldLayout {
	return []fieldLayout{
		{"type", progInfoOffType, 4},
		{"id", progInfoOffID, 4},
		{"jited_prog_len", progInfoOffJitedProgLen, 4},
		{"xlated_prog_len", progInfoOffXlatedProgLen, 4},
		{"nr_map_ids", progInfoOffNrMapIDs, 4},
		{"map_ids", progInfoOffMapIDs, 8},
		{"name", progInfoOffName, BPF_OBJ_NAME_LEN},
		{"nr_jited_ksyms", progInfoOffNrJitedKsyms, 4},
		{"nr_jited_func_lens", progInfoOffNrJitedFuncLens, 4},
		{"jited_ksyms", progInfoOffJitedKsyms, 8},
		{"jited_func_lens", progInfoOffJitedFuncLens, 8},
		{"btf_id", progInfoOffBtfID, 4},
		{"nr_line_info", progInfoOffNrLineInfo, 4},
		{"line_info", progInfoOffLineInfo, 8},
		{"jited_line_info", progInfoOffJitedLineInfo, 8},
		{"nr_jited_line_info", progInfoOffNrJitedLineInfo, 4},
		{"line_info_rec_size", progInfoOffLineInfoRecSize, 4},
		{"jited_line_info_rec_size", progInfoOffJitedLineInfoRecSize, 4},
		{"attach_btf_obj_id", progInfoOffAttachBtfObjID, 4},
		{"attach_btf_id", progInfoOffAttachBtfID, 4},
	}
}

// progInfoArray is one variable-length array of struct bpf_prog_info: the
// offsets of its element count and user pointer, and either the offset of its
// record size or a fixed element size.
type progInfoArray struct {
	countOff   int
	ptrOff     int
	recSizeOff int
	elemSize   uint32
}

// The arrays ProgInfoByFD asks the kernel to fill.
var (
	progInfoMapIDs        = progInfoArray{countOff: progInfoOffNrMapIDs, ptrOff: progInfoOffMapIDs, elemSize: 4}
	progInfoJitedKsyms    = progInfoArray{countOff: progInfoOffNrJitedKsyms, ptrOff: progInfoOffJitedKsyms, elemSize: 8}
	progInfoJitedFuncLens = progInfoArray{countOff: progInfoOffNrJitedFuncLens, ptrOff: progInfoOffJitedFuncLens, elemSize: 4}
	progInfoLineInfo      = progInfoArray{countOff: progInfoOffNrLineInfo, ptrOff: progInfoOffLineInfo, recSizeOff: progInfoOffLineInfoRecSize}
	progInfoJitedLineInfo = progInfoArray{countOff: progInfoOffNrJitedLineInfo, ptrOff: progInfoOffJitedLineInfo, recSizeOff: progInfoOffJitedLineInfoRecSize}
)

func (a progInfoArray) recSize(info []byte) uint32 {
	if a.elemSize != 0 {
		return a.elemSize
	}
	return binary.NativeEndian.Uint32(info[a.recSizeOff:])
}

// request allocates the array the kernel reported in first and points req at
// it. It returns nil and leaves req untouched when the array is empty.
func (a progInfoArray) request(first, req []byte) []byte {
	count := binary.NativeEndian.Uint32(first[a.countOff:])
	recSize := a.recSize(first)
	if count == 0 || recSize == 0 {
		return nil
	}

	buf := make([]byte, int(count)*int(recSize))
	binary.NativeEndian.PutUint32(req[a.countOff:], count)
	if a.elemSize == 0 {
		binary.NativeEndian.PutUint32(req[a.recSizeOff:], recSize)
	}
	binary.NativeEndian.PutUint64(req[a.ptrOff:], uint64(addr(buf)))
	return buf
}

// result returns the part of buf the kernel filled. It returns nil when the
// array was not requested or the kernel cleared the pointer instead of
// copying, which it does for the jited arrays when the caller may not read
// kernel addresses.
func (a progInfoArray) result(info, buf []byte) []byte {
	if buf == nil || binary.NativeEndian.Uint64(info[a.ptrOff:]) == 0 {
		return nil
	}
	n := uint64(binary.NativeEndian.Uint32(info[a.countOff:])) * uint64(a.recSize(info))
	if n < uint64(len(buf)) {
		buf = buf[:n]
	}
	return buf
}

// progInfoBufs holds the arrays of the second BPF_OBJ_GET_INFO_BY_FD call.
type progInfoBufs struct {
	mapIDs        []byte
	jitedKsyms    []byte
	jitedFuncLens []byte
	lineInfo      []byte
	jitedLineInfo []byte
}

// newProgInfoRequest builds the second call from the counts and record sizes
// the kernel reported in first. Every other field is zero, so the kernel
// copies only these arrays.
func newProgInfoRequest(first []byte) ([]byte, *progInfoBufs) {
	req := make([]byte, ProgInfoSize)
	bufs := &progInfoBufs{
		mapIDs:        progInfoMapIDs.request(first, req),
		jitedKsyms:    progInfoJitedKsyms.request(first, req),
		jitedFuncLens: progInfoJitedFuncLens.request(first, req),
		lineInfo:      progInfoLineInfo.request(first, req),
		jitedLineInfo: progInfoJitedLineInfo.request(first, req),
	}
	return req, bufs
}

// decodeProgInfo decodes a filled struct bpf_prog_info and the arrays the
// kernel copied into bufs.
func decodeProgInfo(info []byte, bufs *progInfoBufs) *ProgInfo {
	return &ProgInfo{
		Type:                 binary.NativeEndian.Uint32(info[progInfoOffType:]),
		ID:                   binary.NativeEndian.Uint32(info[progInfoOffID:]),
		JitedProgLen:         binary.NativeEndian.Uint32(info[progInfoOffJitedProgLen:]),
		XlatedProgLen:        binary.NativeEndian.Uint32(info[progInfoOffXlatedProgLen:]),
		NrMapIDs:             binary.NativeEndian.Uint32(info[progInfoOffNrMapIDs:]),
		MapIDs:               uint32s(progInfoMapIDs.result(info, bufs.mapIDs)),
		BtfID:                binary.NativeEndian.Uint32(info[progInfoOffBtfID:]),
		Name:                 cString(info, progInfoOffName, BPF_OBJ_NAME_LEN),
		NrJitedKsyms:         binary.NativeEndian.Uint32(info[progInfoOffNrJitedKsyms:]),
		NrJitedFuncLens:      binary.NativeEndian.Uint32(info[progInfoOffNrJitedFuncLens:]),
		JitedKsyms:           uint64s(progInfoJitedKsyms.result(info, bufs.jitedKsyms)),
		JitedFuncLens:        uint32s(progInfoJitedFuncLens.result(info, bufs.jitedFuncLens)),
		NrLineInfo:           binary.NativeEndian.Uint32(info[progInfoOffNrLineInfo:]),
		LineInfo:             progInfoLineInfo.result(info, bufs.lineInfo),
		JitedLineInfo:        progInfoJitedLineInfo.result(info, bufs.jitedLineInfo),
		NrJitedLineInfo:      binary.NativeEndian.Uint32(info[progInfoOffNrJitedLineInfo:]),
		LineInfoRecSize:      binary.NativeEndian.Uint32(info[progInfoOffLineInfoRecSize:]),
		JitedLineInfoRecSize: binary.NativeEndian.Uint32(info[progInfoOffJitedLineInfoRecSize:]),
		AttachBtfObjID:       binary.NativeEndian.Uint32(info[progInfoOffAttachBtfObjID:]),
		AttachBtfID:          binary.NativeEndian.Uint32(info[progInfoOffAttachBtfID:]),
	}
}

// MapInfoByFD returns the kernel metadata for a map descriptor, with one
// BPF_OBJ_GET_INFO_BY_FD and no hash. It passes a zeroed struct
// bpf_map_info of MapInfoSize bytes; a kernel with a shorter struct fills
// its own part and leaves the fields past it zero.
//
// The descriptor is passed to the kernel unchecked: a closed or negative
// one is the kernel's EBADFD and one that is no BPF object its EINVAL. The
// kernel does not check the kind of a BPF object, so the descriptor of a
// program, BTF or link fills the buffer with that object's info, which
// the result then holds as map fields.
func MapInfoByFD(fd int) (*MapInfo, error) {
	info, _, err := mapInfoLenByFD(fd)
	return info, err
}

// MapInfoWithHashByFD returns what MapInfoByFD does and the map's hash. When
// the kernel copied the hash fields, which Linux 6.18 added, a second call
// asks for the hash, as mapHashByFD describes; the kernel refuses the
// whole request for a map without one, so the first call has no hash
// buffer.
func MapInfoWithHashByFD(fd int) (*MapInfo, error) {
	info, n, err := mapInfoLenByFD(fd)
	if err != nil {
		return nil, err
	}
	if n >= mapInfoHashEnd {
		info.Hash = mapHashByFD(fd)
	}
	return info, nil
}

// mapInfoLenByFD returns the decoded map info of fd and the info_len the
// kernel wrote back.
func mapInfoLenByFD(fd int) (*MapInfo, uint32, error) {
	buf := make([]byte, MapInfoSize)
	n, err := objInfoLenByFD(fd, buf)
	if err != nil {
		return nil, 0, err
	}
	return decodeMapInfo(buf), n, nil
}

// mapHashByFD asks the kernel for the hash of the map descriptor fd, with
// hash pointing at a buffer of MapHashSize bytes and hash_size set to it,
// and returns the buffer, or nil when the kernel gives no hash. The kernel
// computes the hash only for a map type that has one, an array, and only
// once the map is frozen; it refuses the request with EINVAL for another
// map type and EPERM for an array that is not frozen. A program
// descriptor's info has output-only fields at those offsets, so its
// request succeeds and leaves the buffer as it was, all zero, which no
// SHA-256 hash is. The info of a BTF object or a link is shorter than the
// hash fields, so MapInfoWithHashByFD makes no second request for one.
func mapHashByFD(fd int) []byte {
	req := make([]byte, MapInfoSize)
	hash := make([]byte, MapHashSize)
	binary.NativeEndian.PutUint64(req[mapInfoOffHash:], uint64(addr(hash)))
	binary.NativeEndian.PutUint32(req[mapInfoOffHashSize:], MapHashSize)
	err := objInfoByFD(fd, req)
	runtime.KeepAlive(hash)
	if err != nil || bytes.Count(hash, []byte{0}) == len(hash) {
		return nil
	}
	return hash
}

// ProgInfoByFD returns the kernel metadata for a program descriptor,
// including the ids of its maps, its line info, jited line info, jited
// function addresses and jited function lengths.
//
// It calls BPF_OBJ_GET_INFO_BY_FD twice. The first call has no array pointers
// and returns the counts and record sizes; the second passes buffers of those
// sizes. The kernel withholds the jited arrays from a caller that may not
// read kernel addresses: their counts are still set, but the arrays are nil.
func ProgInfoByFD(fd int) (*ProgInfo, error) {
	first := make([]byte, ProgInfoSize)
	if err := objInfoByFD(fd, first); err != nil {
		return nil, err
	}

	req, bufs := newProgInfoRequest(first)
	err := objInfoByFD(fd, req)
	runtime.KeepAlive(bufs)
	if err != nil {
		return nil, err
	}
	return decodeProgInfo(req, bufs), nil
}

// objInfoByFD fills info with BPF_OBJ_GET_INFO_BY_FD for a descriptor.
func objInfoByFD(fd int, info []byte) error {
	_, err := objInfoLenByFD(fd, info)
	return err
}

// objInfoLenByFD fills info with BPF_OBJ_GET_INFO_BY_FD for a descriptor
// and returns the info_len the kernel writes back: the bytes it copied,
// the smaller of len(info) and the size of its own struct.
func objInfoLenByFD(fd int, info []byte) (uint32, error) {
	attr := &ObjInfoAttr{
		BpfFD:   uint32(fd),
		InfoLen: uint32(len(info)),
		Info:    uint64(addr(info)),
	}

	buf := attr.Marshal()
	_, err := bpf(BPF_OBJ_GET_INFO_BY_FD, buf)
	runtime.KeepAlive(info)
	if err != nil {
		return 0, err
	}
	return binary.NativeEndian.Uint32(buf[objInfoOffInfoLen:]), nil
}

func cString(buf []byte, off, size int) string {
	b := buf[off : off+size]
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

func uint64s(buf []byte) []uint64 {
	if buf == nil {
		return nil
	}
	out := make([]uint64, len(buf)/8)
	for i := range out {
		out[i] = binary.NativeEndian.Uint64(buf[i*8:])
	}
	return out
}

func uint32s(buf []byte) []uint32 {
	if buf == nil {
		return nil
	}
	out := make([]uint32, len(buf)/4)
	for i := range out {
		out[i] = binary.NativeEndian.Uint32(buf[i*4:])
	}
	return out
}
