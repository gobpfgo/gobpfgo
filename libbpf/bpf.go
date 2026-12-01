// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/bpf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: libbpf_set_memlock_rlim, bpf_prog_bind_map, bpf_map_get_info_by_fd

//go:build linux && (amd64 || arm64)

package libbpf

import "github.com/gobpfgo/gobpfgo/internal/sys"

// LibbpfSetMemlockRlim sets the value, in bytes, that the library gives
// RLIMIT_MEMLOCK on a kernel that charges BPF memory to that limit, as
// Linux does before 5.11. The default is unix.RLIM_INFINITY, and 0 keeps
// the library from changing the limit. The value and the limit are
// process-wide: they apply to every object, every BpfMapCreate and every
// goroutine.
//
// The process's first map, program or BTF load, a feature probe's or the
// object prepare's included, first loads a two-instruction socket filter
// that calls bpf_ktime_get_coarse_ns, a helper of Linux 5.11, to learn
// whether the kernel charges BPF memory to the memory cgroup instead, and
// keeps the answer for the life of the process. A probe the kernel refuses,
// or a signal interrupts, counts as no memory cgroup accounting. Without
// it, that first load sets the soft and the hard limit to the value, once,
// whatever the limit was before. A refused setrlimit, EPERM for a process
// without CAP_SYS_RESOURCE that asks for more than its hard limit, leaves
// the limit as it was and is not tried again, and the load goes on; when
// that first load is BpfObjectPrepare's or BpfObjectLoad's, they print
// libbpf's warning about it. With memory cgroup accounting the library
// never changes the limit.
//
// Call it before the first load. Once that load has run on a kernel without
// memory cgroup accounting, it returns an *Error with EBUSY and changes
// nothing, also when the value was 0; on a kernel with the accounting it
// always succeeds.
func LibbpfSetMemlockRlim(memlockBytes uintptr) error {
	if err := sys.SetMemlockRlim(uint64(memlockBytes)); err != nil {
		return &Error{Op: "libbpf_set_memlock_rlim", Errno: errnoFromError(err)}
	}
	return nil
}

// BpfProgBindMap makes the loaded program progFD hold a reference to the
// map mapFD, as if the program's code used it: the kernel lists the map
// among the program's maps, and the map lives as long as the program, also
// after every descriptor of it is closed. Binding a map the program already
// holds changes nothing and succeeds. The program and the map need not come
// from the same object, or from an object at all.
//
// A program from BpfProgramClone holds only the maps its code uses; bind
// the others it needs with this call, such as the object's .rodata maps,
// which BpfObjectLoad and BpfProgramLoad bind to each program they load so
// that tools find the program's metadata through its maps.
//
// The descriptors go to the kernel unchecked, with no flags. A refused bind
// returns an *Error with the kernel errno: EBADF for a closed or negative
// descriptor and EINVAL for one that is not a program or not a map, the
// program descriptor checked first. The command needs Linux 5.10.
func BpfProgBindMap(progFD, mapFD int) error {
	if err := sys.ProgBindMap(progFD, mapFD, 0); err != nil {
		return &Error{Op: "bpf_prog_bind_map", Errno: errnoFromError(err)}
	}
	return nil
}

// BpfMapInfo is the metadata the kernel reports for a map.
//
// Type is the map type, a BpfMapType value, ID its kernel id and Name the
// name it was created with. Ifindex, NetnsDev and NetnsIno are the
// interface and the network namespace device and inode of a map offloaded
// to a device, and 0 for other maps. BtfID is the id of the BTF object the
// map was created with and BtfKeyTypeID and BtfValueTypeID its key and
// value types there, all 0 for a map created without BTF.
// BtfVmlinuxValueTypeID is the kernel BTF type of a struct_ops map's value
// and BtfVmlinuxID the id of the kernel BTF object that holds it, vmlinux
// or a module; both are 0 for other maps, and BtfVmlinuxID is 0 on a
// kernel older than 6.9, which does not report it. MapExtra is the
// map_extra the map was created with, and 0 on a kernel older than 5.16,
// which does not report it.
//
// Hash is the SHA-256 hash the kernel computes over the values of a frozen
// array map, all max_entries of them, each padded to 8 bytes as the kernel
// stores it: 32 bytes, from Linux 6.18. It is nil for any other map type,
// for an array that is not frozen, on an older kernel and for a descriptor
// that is not a map. A .rodata map, which the object load freezes, has one.
type BpfMapInfo struct {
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

// BpfMapInfoByFD returns the kernel's metadata for the map descriptor fd,
// such as BpfMapFD of a loaded map or a descriptor from BpfMapCreate.
//
// The call asks with a zeroed info of the size this package knows; a
// kernel whose info is shorter fills its part and leaves the newer fields
// 0. The descriptor goes to the kernel unchecked. A refused call returns
// an *Error with the kernel errno: EBADFD for a closed or negative
// descriptor and EINVAL for one that is not a BPF object. The kernel does
// not check that the object is a map, so the descriptor of a program, BTF
// object or link returns that object's metadata read as map fields, with
// no error.
//
// The kernel writes a map's hash only into a buffer the request points at,
// and refuses the whole request for a map without a hash, so the call asks
// for the hash in a second request, on a kernel whose info has the hash
// fields; a refused second request leaves Hash nil and is not an error. C
// callers of bpf_map_get_info_by_fd pass their own buffer in one request.
func BpfMapInfoByFD(fd int) (*BpfMapInfo, error) {
	info, err := sys.MapInfoWithHashByFD(fd)
	if err != nil {
		return nil, &Error{Op: "bpf_map_get_info_by_fd", Errno: errnoFromError(err)}
	}
	return &BpfMapInfo{
		Type:                  info.Type,
		ID:                    info.ID,
		KeySize:               info.KeySize,
		ValueSize:             info.ValueSize,
		MaxEntries:            info.MaxEntries,
		MapFlags:              info.MapFlags,
		Name:                  info.Name,
		Ifindex:               info.Ifindex,
		BtfVmlinuxValueTypeID: info.BtfVmlinuxValueTypeID,
		NetnsDev:              info.NetnsDev,
		NetnsIno:              info.NetnsIno,
		BtfID:                 info.BtfID,
		BtfKeyTypeID:          info.BtfKeyTypeID,
		BtfValueTypeID:        info.BtfValueTypeID,
		BtfVmlinuxID:          info.BtfVmlinuxID,
		MapExtra:              info.MapExtra,
		Hash:                  info.Hash,
	}, nil
}
