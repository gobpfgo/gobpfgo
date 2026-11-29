// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: bpf_object__populate_internal_map, array_map_mmap_sz, bpf_map_mmap_sz, bpf_map__destroy

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// arrayMapMmapSize is the size of the memory of an array or per-CPU array
// map of maxEntries values of valueSize bytes: each value rounded up to 8
// bytes, and the whole rounded up to pages.
func arrayMapMmapSize(valueSize, maxEntries uint32) int {
	return roundup(roundup(int(valueSize), 8)*int(maxEntries), os.Getpagesize())
}

// mmapInternalMap gives the internal map m, which the load just created and
// populated, the memory BpfMapInitialValue returns from then on. A map
// created with BPF_F_MMAPABLE is mapped shared, so user space and programs
// share its value: read-only when BPF_F_RDONLY_PROG keeps programs from
// writing it, as for the frozen .rodata and .kconfig maps, and writable
// otherwise. A per-CPU data map, which the kernel cannot map, gets a
// read-only copy of the initial value the load wrote. Any other internal
// map has no initial value afterwards. The memory stays until
// BpfObjectClose, even when the load fails later.
//
// The kernel map is mapped at an address the kernel picks, so the object's
// buffer, which BpfMapInitialValue returned before the load, stays where
// it is and no longer affects the map.
func mmapInternalMap(m *BpfMap) error {
	size := arrayMapMmapSize(m.valueSize, m.maxEntries)
	switch {
	case m.mapFlags&unix.BPF_F_MMAPABLE != 0:
		prot := unix.PROT_READ | unix.PROT_WRITE
		if m.mapFlags&unix.BPF_F_RDONLY_PROG != 0 {
			prot = unix.PROT_READ
		}
		mem, err := unix.Mmap(m.fd, 0, size, prot, unix.MAP_SHARED)
		if err != nil {
			return mmapError("mmap", fmt.Sprintf("map '%s': failed to re-mmap() contents", BpfMapName(m)), err)
		}
		m.mmaped = mem
	case m.libbpfType == libbpfMapPercpu:
		mem, err := readOnlyCopy(m, size)
		if err != nil {
			return err
		}
		m.mmaped = mem
	default:
		m.noInitialValue = true
	}
	return nil
}

// readOnlyCopy returns a shared anonymous mapping of size bytes that starts
// with the initial value of the per-CPU data map m and that nothing can
// write.
func readOnlyCopy(m *BpfMap, size int) ([]byte, error) {
	mem, err := unix.Mmap(-1, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED|unix.MAP_ANONYMOUS)
	if err != nil {
		return nil, mmapError("mmap", fmt.Sprintf("failed to alloc map '%s' content buffer", m.name), err)
	}
	copy(mem, m.initialValue)
	if err := unix.Mprotect(mem, unix.PROT_READ); err != nil {
		unix.Munmap(mem)
		return nil, mmapError("mprotect", fmt.Sprintf("map '%s': failed to mprotect() contents", BpfMapName(m)), err)
	}
	return mem, nil
}

// mmapError is the error of a failed mmap or mprotect call op, with
// libbpf's message msg followed by the errno's name.
func mmapError(op, msg string, err error) error {
	errno := errnoFromError(err)
	return &Error{Op: op, Errno: errno, Log: msg + ": " + libbpfErrstr(errno)}
}

// unmapMaps releases the memory the load mapped for each map of maps that
// has some: an arena, an internal map's kernel value or a per-CPU data
// map's read-only copy.
func unmapMaps(maps []*BpfMap) {
	for _, m := range maps {
		if m.mmaped != nil {
			unix.Munmap(m.mmaped)
			m.mmaped = nil
		}
	}
}
