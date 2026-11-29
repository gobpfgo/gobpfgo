// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: create_placeholder_fd, bpf_object__add_map

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"errors"
	"fmt"

	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// placeholderFDName is the memfd name of a map's placeholder descriptor, as
// /proc/<pid>/fd shows it.
const placeholderFDName = "libbpf-placeholder-fd"

// createPlaceholderFD returns a new placeholder descriptor: an empty memfd
// named placeholderFDName, close-on-exec and sealed against execution, kept
// off the standard descriptors. A kernel before 6.3, which rejects
// MFD_NOEXEC_SEAL with EINVAL, gets one without the seal.
func createPlaceholderFD() (int, error) {
	return placeholderFD(unix.MemfdCreate)
}

// placeholderFD creates a placeholder descriptor with memfdCreate, as
// createPlaceholderFD describes.
func placeholderFD(memfdCreate func(name string, flags int) (int, error)) (int, error) {
	flags := unix.MFD_CLOEXEC | unix.MFD_NOEXEC_SEAL
	fd, err := sys.EnsureGoodFD(memfdCreate(placeholderFDName, flags))
	if err == nil || !errors.Is(err, unix.EINVAL) {
		return fd, err
	}
	return sys.EnsureGoodFD(memfdCreate(placeholderFDName, flags&^unix.MFD_NOEXEC_SEAL))
}

// createMapPlaceholders gives each of maps, in order, a placeholder
// descriptor as its descriptor, and then one to its inner map, if it has
// one. The load later duplicates the kernel map onto that number, so the
// number a map has from the open stays its descriptor; a map the load does
// not create keeps the placeholder. On failure the placeholders already
// created are closed, the inner maps' among them, and the error names the
// map.
func createMapPlaceholders(maps []*BpfMap) error {
	for _, m := range maps {
		err := createMapPlaceholder(m)
		if err == nil && m.innerMap != nil {
			err = createMapPlaceholder(m.innerMap)
		}
		if err != nil {
			closeMapFDs(maps)
			destroyInnerMaps(maps)
			return err
		}
	}
	return nil
}

// createMapPlaceholder gives m a placeholder descriptor, or returns the
// open error that names m.
func createMapPlaceholder(m *BpfMap) error {
	fd, err := createPlaceholderFD()
	if err != nil {
		return &Error{
			Op:    "bpf_object__open",
			Errno: errnoFromError(err),
			Log:   fmt.Sprintf("map '%s': failed to create a placeholder descriptor", BpfMapName(m)),
		}
	}
	m.fd = fd
	return nil
}

// closeMapFDs closes the descriptor of each of maps that has one, the
// placeholder or the kernel map, and leaves it -1, so a second call closes
// nothing. Close errors are ignored.
func closeMapFDs(maps []*BpfMap) {
	for _, m := range maps {
		if m.fd >= 0 {
			unix.Close(m.fd)
			m.fd = -1
		}
	}
}
