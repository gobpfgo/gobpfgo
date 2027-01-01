// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/bpf.c
// libbpf-commit: 1b5fe836003adb2e5dc649ba600f70523c551d42
// libbpf-symbols: bpf_prog_load, bpf_prog_bind_map

//go:build linux && (amd64 || arm64)

package sys

import (
	"encoding/binary"
	"errors"
	"runtime"

	"golang.org/x/sys/unix"
)

// ProgLoadAttrSize is offsetofend(union bpf_attr, entry_rec_size) on 64-bit
// Linux. It is the size libbpf passes to BPF_PROG_LOAD: the attribute grew
// past keyring_id with the entries fields, which name more main programs
// sharing the insns, and libbpf sends the whole attribute either way. The
// port never sets them, so they travel as zero.
const ProgLoadAttrSize = 184

// Offsets inside union bpf_attr for the BPF_PROG_LOAD command.
const (
	progLoadOffProgType           = 0
	progLoadOffInsnCnt            = 4
	progLoadOffInsns              = 8
	progLoadOffLicense            = 16
	progLoadOffLogLevel           = 24
	progLoadOffLogSize            = 28
	progLoadOffLogBuf             = 32
	progLoadOffKernVersion        = 40
	progLoadOffProgFlags          = 44
	progLoadOffProgName           = 48
	progLoadOffProgIfindex        = 64
	progLoadOffExpectedAttachType = 68
	progLoadOffProgBtfFD          = 72
	progLoadOffFuncInfoRecSize    = 76
	progLoadOffFuncInfo           = 80
	progLoadOffFuncInfoCnt        = 88
	progLoadOffLineInfoRecSize    = 92
	progLoadOffLineInfo           = 96
	progLoadOffLineInfoCnt        = 104
	progLoadOffAttachBtfID        = 108
	progLoadOffAttachProgFD       = 112
	progLoadOffAttachBtfObjFD     = 112
	progLoadOffFdArray            = 120
	progLoadOffProgTokenFD        = 144
	progLoadOffFdArrayCnt         = 148
	progLoadOffEntries            = 168
	progLoadOffEntryCnt           = 176
	progLoadOffEntryRecSize       = 180
)

// ProgLoadAttr is the BPF_PROG_LOAD view of union bpf_attr. Insns, License,
// LogBuf, FuncInfo, LineInfo and FdArray are addresses written by ProgLoad;
// the remaining fields are scalar and default to zero.
//
// FdArrayCnt is the number of descriptors in the fd array when the caller
// sends it as a continuous array: the kernel then binds every map in it to
// the program, whether an instruction refers to the map or not. Zero sends
// the array without a count, as kfunc calls name their module BTF slots.
//
// ProgTokenFD is the BPF token the load is checked against, in place of
// the caller's own capabilities; the kernel reads it only when ProgFlags
// has BPF_F_TOKEN_FD, so a caller sets both or neither.
//
// AttachProgFD and AttachBtfObjFD share one field of the attribute: the
// descriptor of the BPF program whose function AttachBtfID names, for a
// freplace program or a tracing program attached to another program, or
// the module BTF that holds the AttachBtfID type. Marshal writes
// AttachProgFD when it is nonzero and AttachBtfObjFD otherwise, and
// ProgLoad refuses both with EINVAL, as libbpf's bpf_prog_load does.
type ProgLoadAttr struct {
	ProgType           uint32
	InsnCnt            uint32
	Insns              uint64
	License            uint64
	LogLevel           uint32
	LogSize            uint32
	LogBuf             uint64
	KernVersion        uint32
	ProgFlags          uint32
	ProgName           [BPF_OBJ_NAME_LEN]byte
	ProgIfindex        uint32
	ExpectedAttachType uint32
	ProgBtfFD          uint32
	FuncInfoRecSize    uint32
	FuncInfo           uint64
	FuncInfoCnt        uint32
	LineInfoRecSize    uint32
	LineInfo           uint64
	LineInfoCnt        uint32
	AttachBtfID        uint32
	AttachProgFD       uint32
	AttachBtfObjFD     int32
	FdArray            uint64
	ProgTokenFD        int32
	FdArrayCnt         uint32
}

// SetProgName copies name into the 16-byte prog_name field, truncating to 15
// bytes and NUL-terminating like the kernel object name.
func (a *ProgLoadAttr) SetProgName(name string) {
	a.ProgName = [BPF_OBJ_NAME_LEN]byte{}
	if len(name) > BPF_OBJ_NAME_LEN-1 {
		name = name[:BPF_OBJ_NAME_LEN-1]
	}
	copy(a.ProgName[:], name)
}

// Marshal returns the bytes for bpf(BPF_PROG_LOAD, ...).
func (a *ProgLoadAttr) Marshal() []byte {
	buf := make([]byte, ProgLoadAttrSize)

	binary.NativeEndian.PutUint32(buf[progLoadOffProgType:], a.ProgType)
	binary.NativeEndian.PutUint32(buf[progLoadOffInsnCnt:], a.InsnCnt)
	binary.NativeEndian.PutUint64(buf[progLoadOffInsns:], a.Insns)
	binary.NativeEndian.PutUint64(buf[progLoadOffLicense:], a.License)
	binary.NativeEndian.PutUint32(buf[progLoadOffLogLevel:], a.LogLevel)
	binary.NativeEndian.PutUint32(buf[progLoadOffLogSize:], a.LogSize)
	binary.NativeEndian.PutUint64(buf[progLoadOffLogBuf:], a.LogBuf)
	binary.NativeEndian.PutUint32(buf[progLoadOffKernVersion:], a.KernVersion)
	binary.NativeEndian.PutUint32(buf[progLoadOffProgFlags:], a.ProgFlags)
	copy(buf[progLoadOffProgName:progLoadOffProgName+BPF_OBJ_NAME_LEN], a.ProgName[:])
	binary.NativeEndian.PutUint32(buf[progLoadOffProgIfindex:], a.ProgIfindex)
	binary.NativeEndian.PutUint32(buf[progLoadOffExpectedAttachType:], a.ExpectedAttachType)
	binary.NativeEndian.PutUint32(buf[progLoadOffProgBtfFD:], a.ProgBtfFD)
	binary.NativeEndian.PutUint32(buf[progLoadOffFuncInfoRecSize:], a.FuncInfoRecSize)
	binary.NativeEndian.PutUint64(buf[progLoadOffFuncInfo:], a.FuncInfo)
	binary.NativeEndian.PutUint32(buf[progLoadOffFuncInfoCnt:], a.FuncInfoCnt)
	binary.NativeEndian.PutUint32(buf[progLoadOffLineInfoRecSize:], a.LineInfoRecSize)
	binary.NativeEndian.PutUint64(buf[progLoadOffLineInfo:], a.LineInfo)
	binary.NativeEndian.PutUint32(buf[progLoadOffLineInfoCnt:], a.LineInfoCnt)
	binary.NativeEndian.PutUint32(buf[progLoadOffAttachBtfID:], a.AttachBtfID)
	if a.AttachProgFD != 0 {
		binary.NativeEndian.PutUint32(buf[progLoadOffAttachProgFD:], a.AttachProgFD)
	} else {
		binary.NativeEndian.PutUint32(buf[progLoadOffAttachBtfObjFD:], uint32(a.AttachBtfObjFD))
	}
	binary.NativeEndian.PutUint64(buf[progLoadOffFdArray:], a.FdArray)
	binary.NativeEndian.PutUint32(buf[progLoadOffProgTokenFD:], uint32(a.ProgTokenFD))
	binary.NativeEndian.PutUint32(buf[progLoadOffFdArrayCnt:], a.FdArrayCnt)

	return buf
}

func progLoadFieldLayout() []fieldLayout {
	return []fieldLayout{
		{"prog_type", progLoadOffProgType, 4},
		{"insn_cnt", progLoadOffInsnCnt, 4},
		{"insns", progLoadOffInsns, 8},
		{"license", progLoadOffLicense, 8},
		{"log_level", progLoadOffLogLevel, 4},
		{"log_size", progLoadOffLogSize, 4},
		{"log_buf", progLoadOffLogBuf, 8},
		{"kern_version", progLoadOffKernVersion, 4},
		{"prog_flags", progLoadOffProgFlags, 4},
		{"prog_name", progLoadOffProgName, BPF_OBJ_NAME_LEN},
		{"prog_ifindex", progLoadOffProgIfindex, 4},
		{"expected_attach_type", progLoadOffExpectedAttachType, 4},
		{"prog_btf_fd", progLoadOffProgBtfFD, 4},
		{"func_info_rec_size", progLoadOffFuncInfoRecSize, 4},
		{"func_info", progLoadOffFuncInfo, 8},
		{"func_info_cnt", progLoadOffFuncInfoCnt, 4},
		{"line_info_rec_size", progLoadOffLineInfoRecSize, 4},
		{"line_info", progLoadOffLineInfo, 8},
		{"line_info_cnt", progLoadOffLineInfoCnt, 4},
		{"attach_btf_id", progLoadOffAttachBtfID, 4},
		{"attach_prog_fd", progLoadOffAttachProgFD, 4},
		{"attach_btf_obj_fd", progLoadOffAttachBtfObjFD, 4},
		{"fd_array", progLoadOffFdArray, 8},
		{"prog_token_fd", progLoadOffProgTokenFD, 4},
		{"fd_array_cnt", progLoadOffFdArrayCnt, 4},
		{"entries", progLoadOffEntries, 8},
		{"entry_cnt", progLoadOffEntryCnt, 4},
		{"entry_rec_size", progLoadOffEntryRecSize, 4},
	}
}

// progLoadAttempts is how many times ProgLoad retries a load that returns
// EAGAIN, which the verifier returns when a signal is pending. It matches
// libbpf's PROG_LOAD_ATTEMPTS.
const progLoadAttempts = 5

// retryProgLoad calls load until it does not return EAGAIN or attempts runs
// out, and returns the last result.
func retryProgLoad(attempts int, load func() (int, error)) (int, error) {
	var fd int
	var err error
	for range attempts {
		fd, err = load()
		if err == nil || !errors.Is(err, unix.EAGAIN) {
			return fd, err
		}
	}
	return fd, err
}

// ProgLoad loads a BPF program into the kernel and returns its file
// descriptor, which is never 0, 1 or 2, as EnsureGoodFD describes. insns
// and license are copied by the kernel during the call; logBuf may be nil
// or a buffer for the verifier log. funcInfo and lineInfo may be nil or the
// struct bpf_func_info and struct bpf_line_info records.
// fdArray may be nil or the native-endian 32-bit descriptors a kfunc call
// names by index in its offset field, sent with attr.FdArrayCnt, which is 0
// unless the caller binds the array's maps to the program.
//
// A load that fails with EAGAIN is retried up to progLoadAttempts times, as
// libbpf does, because the verifier returns it when a signal is pending.
// Every other error is returned at once.
//
// The caller sets ProgType, InsnCnt, ProgFlags, ExpectedAttachType and
// ProgBtfFD before calling, plus the record size and count of each record
// array it passes. The caller owns the descriptor and must close it with
// unix.Close. It first raises RLIMIT_MEMLOCK where the kernel needs it, as
// BumpRlimitMemlock describes, and goes on whether that succeeded or not;
// then it returns EINVAL before the load when insns or license is empty or
// both AttachProgFD and AttachBtfObjFD are set.
func ProgLoad(attr *ProgLoadAttr, insns, license, logBuf, funcInfo, lineInfo, fdArray []byte) (int, error) {
	BumpRlimitMemlock()

	if len(insns) == 0 || len(license) == 0 {
		return -1, unix.EINVAL
	}
	if attr.AttachProgFD != 0 && attr.AttachBtfObjFD != 0 {
		return -1, unix.EINVAL
	}

	attr.Insns = uint64(addr(insns))
	attr.License = uint64(addr(license))
	if len(logBuf) > 0 {
		attr.LogBuf = uint64(addr(logBuf))
		attr.LogSize = uint32(len(logBuf))
	}
	if len(funcInfo) > 0 {
		attr.FuncInfo = uint64(addr(funcInfo))
	}
	if len(lineInfo) > 0 {
		attr.LineInfo = uint64(addr(lineInfo))
	}
	if len(fdArray) > 0 {
		attr.FdArray = uint64(addr(fdArray))
	}

	fd, err := retryProgLoad(progLoadAttempts, func() (int, error) {
		return bpfFD(BPF_PROG_LOAD, attr.Marshal())
	})
	runtime.KeepAlive(insns)
	runtime.KeepAlive(license)
	runtime.KeepAlive(logBuf)
	runtime.KeepAlive(funcInfo)
	runtime.KeepAlive(lineInfo)
	runtime.KeepAlive(fdArray)
	if err != nil {
		return -1, err
	}
	return fd, nil
}

// ProgBindMapAttrSize is offsetofend(union bpf_attr, prog_bind_map) on
// 64-bit Linux. It is the size libbpf passes to BPF_PROG_BIND_MAP.
const ProgBindMapAttrSize = 12

// Offsets inside union bpf_attr for the BPF_PROG_BIND_MAP command.
const (
	progBindMapOffProgFD = 0
	progBindMapOffMapFD  = 4
	progBindMapOffFlags  = 8
)

// ProgBindMapAttr is the BPF_PROG_BIND_MAP view of union bpf_attr.
type ProgBindMapAttr struct {
	ProgFD uint32
	MapFD  uint32
	Flags  uint32
}

// Marshal returns the bytes passed to bpf(BPF_PROG_BIND_MAP, ...).
func (a *ProgBindMapAttr) Marshal() []byte {
	buf := make([]byte, ProgBindMapAttrSize)

	binary.NativeEndian.PutUint32(buf[progBindMapOffProgFD:], a.ProgFD)
	binary.NativeEndian.PutUint32(buf[progBindMapOffMapFD:], a.MapFD)
	binary.NativeEndian.PutUint32(buf[progBindMapOffFlags:], a.Flags)

	return buf
}

// progBindMapFieldLayout is the Go claim about the C layout of the
// BPF_PROG_BIND_MAP fields.
func progBindMapFieldLayout() []fieldLayout {
	return []fieldLayout{
		{"prog_fd", progBindMapOffProgFD, 4},
		{"map_fd", progBindMapOffMapFD, 4},
		{"flags", progBindMapOffFlags, 4},
	}
}

// ProgBindMap calls BPF_PROG_BIND_MAP, which makes the loaded program progFD
// hold a reference to the map mapFD, as if its code used the map, so the
// map lives as long as the program even when no descriptor of it is left.
// Binding a map the program already uses changes nothing. flags must be 0.
// The descriptors are passed to the kernel unchecked: a descriptor that is
// not a program or a map is the kernel's EINVAL, a closed one its EBADF.
// The command needs Linux 5.10.
func ProgBindMap(progFD, mapFD int, flags uint32) error {
	attr := &ProgBindMapAttr{ProgFD: uint32(progFD), MapFD: uint32(mapFD), Flags: flags}
	return BPF(BPF_PROG_BIND_MAP, attr.Marshal())
}
