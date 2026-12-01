// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/bpf.h
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: struct bpf_prog_load_opts

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"encoding/binary"
	"fmt"

	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// BpfProgLoadOpts are the BPF_PROG_LOAD settings of a program load that a
// caller can give or change. BpfProgramClone takes them as overrides of
// the defaults the program and its object give, as it describes. A custom
// section handler's LibbpfProgPrepareLoadFn receives them filled with what
// the load is about to send and may change them; it describes which
// changes each load keeps. The zero value sets nothing.
//
// They are the part of libbpf's bpf_prog_load_opts that the port's loads
// carry. There is no prog_btf_fd and no func_info or line_info records,
// because a load sends the object's BTF and the records the prepare made for
// the code it relocated, and no attempts or log_true_size: a load tries
// again five times on EAGAIN, libbpf's default, and reports no log size.
type BpfProgLoadOpts struct {
	// AttachProgFD is the BPF program whose function AttachBtfID names,
	// for a freplace program or a tracing program attached to another
	// program. It cannot go with AttachBtfObjFD.
	AttachProgFD int

	// ProgFlags are the BPF_F_* load flags, such as BPF_F_SLEEPABLE.
	ProgFlags uint32

	// ProgIfindex is the network interface the program is offloaded or
	// bound to. A program loaded with one does not get the object's
	// arena.
	ProgIfindex uint32

	// KernVersion is the kernel version code, which only kernels before
	// 5.0 read.
	KernVersion uint32

	// ExpectedAttachType is the attach type the program is loaded for,
	// AttachBtfID the BTF id of its attach target and AttachBtfObjFD the
	// BTF object that id is in, 0 for vmlinux.
	ExpectedAttachType BpfAttachType
	AttachBtfID        uint32
	AttachBtfObjFD     int

	// FdArray is the array of map and BTF descriptors the program's
	// instructions name by index, and FdArrayCnt how many of its first
	// descriptors the kernel binds to the program as maps, which only
	// kernels with fd_array_cnt read. An empty FdArray counts as none.
	FdArray    []int
	FdArrayCnt uint32

	// LogLevel is the verifier log level and LogBuf the buffer the kernel
	// writes the first LogSize bytes of. LogBuf and LogSize go together:
	// one without the other is EINVAL.
	LogLevel uint32
	LogBuf   []byte
	LogSize  uint32

	// TokenFD is the BPF token the kernel checks the load against, in place
	// of the caller's capabilities, and reads only when ProgFlags has
	// BPF_F_TOKEN_FD. An object's load sets both to the object's token,
	// when it has one, before a ProgPrepareLoadFn sees them.
	TokenFD int
}

// progLoadOptsOf returns the settings attr, fdArray and the log level,
// buffer and size hold for a load, as a ProgPrepareLoadFn receives them.
// fdArray is in fdArrayBytes' encoding; FdArray gets a copy.
func progLoadOptsOf(attr *sys.ProgLoadAttr, fdArray []byte, logLevel uint32, logBuf []byte, logSize uint32) *BpfProgLoadOpts {
	opts := &BpfProgLoadOpts{
		AttachProgFD:       int(attr.AttachProgFD),
		ProgFlags:          attr.ProgFlags,
		ProgIfindex:        attr.ProgIfindex,
		KernVersion:        attr.KernVersion,
		ExpectedAttachType: BpfAttachType(attr.ExpectedAttachType),
		AttachBtfID:        attr.AttachBtfID,
		AttachBtfObjFD:     int(attr.AttachBtfObjFD),
		FdArrayCnt:         attr.FdArrayCnt,
		LogLevel:           logLevel,
		LogBuf:             logBuf,
		LogSize:            logSize,
		TokenFD:            int(attr.ProgTokenFD),
	}
	for off := 0; off+4 <= len(fdArray); off += 4 {
		opts.FdArray = append(opts.FdArray, int(int32(binary.NativeEndian.Uint32(fdArray[off:]))))
	}
	return opts
}

// setProgLoadAttr writes the settings of opts that BPF_PROG_LOAD carries
// in its attributes into attr and returns the fd array to send, nil for an
// empty one. The log settings are left to the caller.
func setProgLoadAttr(attr *sys.ProgLoadAttr, opts *BpfProgLoadOpts) []byte {
	attr.AttachProgFD = uint32(opts.AttachProgFD)
	attr.ProgFlags = opts.ProgFlags
	attr.ProgIfindex = opts.ProgIfindex
	attr.KernVersion = opts.KernVersion
	attr.ExpectedAttachType = uint32(opts.ExpectedAttachType)
	attr.AttachBtfID = opts.AttachBtfID
	attr.AttachBtfObjFD = int32(opts.AttachBtfObjFD)
	attr.FdArrayCnt = opts.FdArrayCnt
	attr.ProgTokenFD = int32(opts.TokenFD)
	if len(opts.FdArray) == 0 {
		return nil
	}
	return fdsBytes(opts.FdArray)
}

// fdsBytes returns fds as the native-endian 32-bit descriptors of an fd
// array.
func fdsBytes(fds []int) []byte {
	buf := make([]byte, 0, 4*len(fds))
	for _, fd := range fds {
		buf = binary.NativeEndian.AppendUint32(buf, uint32(fd))
	}
	return buf
}

// checkLoadFdArray returns EINVAL, with op, for a load of p whose fd array,
// as fdArray holds it, is shorter than the count attr sends or than the
// highest slot a kernel function call in code names. The kernel reads that
// many descriptors from the array, past the end of a shorter slice.
func checkLoadFdArray(op string, p *BpfProgram, attr *sys.ProgLoadAttr, code *progCode, fdArray []byte) error {
	n := len(fdArray) / 4
	if uint64(attr.FdArrayCnt) > uint64(n) {
		return &Error{Op: op, Errno: unix.EINVAL, Log: fmt.Sprintf("prog '%s': fd_array_cnt %d is past the end of the %d-descriptor array", p.name, attr.FdArrayCnt, n)}
	}
	if slot := maxKfuncSlot(code.insns); slot > 0 && slot >= n {
		return &Error{Op: op, Errno: unix.EINVAL, Log: fmt.Sprintf("prog '%s': a kfunc call names fd array slot %d, past the end of the %d-descriptor array", p.name, slot, n)}
	}
	return nil
}
