// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: bpf_map__reuse_fd

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"strings"

	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// BpfMapReuseFD makes a map use an existing kernel map instead of creating a
// new one.
//
// The call reads the map info from fd, duplicates fd with O_CLOEXEC to a
// number from 3 up, moves the duplicate onto the map's descriptor number
// with dup3 and closes it, and copies the type, key and value sizes, max
// entries, flags, BTF ids and map_extra from the reused map. The map's
// descriptor number does not change: before the load it is the placeholder
// the open created, which now refers to the reused map. BpfObjectLoad then
// skips creating this map and uses the reused one. The caller keeps
// ownership of fd; the map's descriptor is closed with the object.
//
// Call it after BpfObjectOpenFile and before BpfObjectPrepare or
// BpfObjectLoad. After a successful prepare the reused map takes the map's
// descriptor number in the same way, so the programs loaded afterwards use
// the reused map, while the programs already loaded keep the map they were
// loaded with. The kernel checks fd first, so an fd that is not a BPF map, negative
// or closed included, returns the kernel errno: EBADFD for one that is not
// open, or EPERM where unprivileged bpf() is refused. After a failed
// prepare or load, which closed the map's descriptor, and after
// BpfObjectClose, which closed it too, the map has no descriptor number to
// move the duplicate onto: the call returns dup3's EBADF, closes the
// duplicate and leaves the map as it was. A nil map returns EINVAL.
func BpfMapReuseFD(m *BpfMap, fd int) error {
	const op = "bpf_map__reuse_fd"

	if m == nil {
		return &Error{Op: op, Errno: unix.EINVAL}
	}

	info, err := sys.MapInfoByFD(fd)
	if err != nil {
		return &Error{Op: op, Errno: errnoFromError(err)}
	}

	newFD, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		return &Error{Op: op, Errno: errnoFromError(err)}
	}
	if err := sys.ReuseFD(m.fd, newFD); err != nil {
		return &Error{Op: op, Errno: errnoFromError(err)}
	}

	m.reused = true
	m.name = reuseMapName(m.name, info.Name)
	m.mapType = BpfMapType(info.Type)
	m.keySize = info.KeySize
	m.valueSize = info.ValueSize
	m.maxEntries = info.MaxEntries
	m.mapFlags = info.MapFlags
	m.btfKeyTypeID = info.BtfKeyTypeID
	m.btfValueTypeID = info.BtfValueTypeID
	m.mapExtra = info.MapExtra

	return nil
}

// reuseMapName keeps the object name when the kernel truncated it to 15
// bytes and the reused map carries that prefix, the same rule libbpf uses.
func reuseMapName(current, reused string) string {
	if len(reused) == sys.BPF_OBJ_NAME_LEN-1 && strings.HasPrefix(current, reused) {
		return current
	}
	return reused
}
