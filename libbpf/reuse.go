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
// The call reads the map info from fd, duplicates fd with O_CLOEXEC, makes
// the duplicate the map descriptor and copies the type, key and value
// sizes, max entries, flags and BTF ids from the reused map. BpfObjectLoad
// then skips creating this map and uses the duplicate. The caller keeps
// ownership of fd; the duplicate is closed with the object.
//
// Call it after BpfObjectOpenFile and before BpfObjectLoad. After a
// successful load the duplicate takes the map's descriptor number, so the
// programs BpfProgramLoad loads afterwards use the reused map, while the
// programs already loaded keep the map they were loaded with. The kernel
// checks fd first, so an fd that is not a BPF map, negative or closed
// included, returns the kernel errno: EBADFD for one that is not open, or
// EPERM where unprivileged bpf() is refused. After a failed BpfObjectLoad,
// which closed the map's descriptor, and after BpfObjectClose, which
// released the map, it returns EBADF, closes the duplicate and leaves the
// map as it was. A nil map returns EINVAL.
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

	// The duplicate replaces the map's descriptor in place. A failed load
	// closed that descriptor, so there is none to replace, and a closed
	// object released the map with its descriptor.
	if m.obj != nil && (m.obj.closed || (m.obj.attempted && !m.obj.loaded)) {
		unix.Close(newFD)
		return &Error{Op: op, Errno: unix.EBADF}
	}

	if err := replaceMapFD(m, newFD); err != nil {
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

	return nil
}

// replaceMapFD makes newFD m's descriptor and takes ownership of it. A map
// that has a descriptor keeps its number: newFD is duplicated onto it, as
// libbpf's reuse_fd does, and closed, so code that holds the number, such
// as the code BpfObjectLoad relocated for a MANUAL program, reaches the new
// map. A map without one, before the load, takes newFD itself.
func replaceMapFD(m *BpfMap, newFD int) error {
	if m.fd < 0 {
		m.fd = newFD
		return nil
	}
	err := unix.Dup3(newFD, m.fd, unix.O_CLOEXEC)
	unix.Close(newFD)
	return err
}

// reuseMapName keeps the object name when the kernel truncated it to 15
// bytes and the reused map carries that prefix, the same rule libbpf uses.
func reuseMapName(current, reused string) string {
	if len(reused) == sys.BPF_OBJ_NAME_LEN-1 && strings.HasPrefix(current, reused) {
		return current
	}
	return reused
}
