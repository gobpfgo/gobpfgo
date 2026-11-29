// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: bpf_object__create_maps, bpf_object__reuse_map, map_is_reuse_compat, bpf_object_unpin

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"errors"
	"fmt"

	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// createPinnedMap creates m as createMap describes, around its pin path. A
// map with a pin path first takes the map pinned there, as reuseMap
// describes, and is then not created; a map the load created is pinned at
// the path. When the pin finds the path taken, by a map pinned there after
// reuseMap looked, the reuse and the creation are tried once more, as in
// libbpf, and a second refusal fails the load.
func createPinnedMap(m *BpfMap, btfFD int) error {
	const op = "bpf_object__create_maps"

	retried := false
	for {
		if m.pinPath != "" {
			if err := reuseMap(m); err != nil {
				return err
			}
			if retried && m.fd < 0 {
				return &Error{Op: op, Errno: unix.ENOENT, Log: fmt.Sprintf("map '%s': cannot find pinned map", m.name)}
			}
		}
		if err := createMap(m, btfFD); err != nil {
			return err
		}
		if m.pinPath == "" || m.pinned {
			return nil
		}

		err := BpfMapPin(m, nil)
		if err == nil {
			return nil
		}
		errno := errnoFromError(err)
		if !retried && errno == unix.EEXIST {
			retried = true
			continue
		}
		return &Error{Op: op, Errno: errno, Log: autoPinWarning(m, err)}
	}
}

// autoPinWarning returns libbpf's first warning for the failed auto-pin of
// m: the one BpfMapPin gave for the step that failed, or libbpf's own
// "failed to auto-pin" message when it gave none.
func autoPinWarning(m *BpfMap, err error) string {
	var pinErr *Error
	if errors.As(err, &pinErr) && pinErr.Log != "" {
		return pinErr.Log
	}
	return fmt.Sprintf("map '%s': failed to auto-pin at '%s': %s", m.name, m.pinPath, libbpfErrstr(errnoFromError(err)))
}

// reuseMap makes m use the map pinned at its pin path, as BpfMapReuseFD
// does, and marks m pinned. Nothing pinned at the path leaves m alone, to
// be created. A pinned map that does not match m's definition, as
// mapReuseMismatch decides, is EINVAL, and any other BPF_OBJ_GET failure
// ends the load with its errno, both with libbpf's message.
func reuseMap(m *BpfMap) error {
	const op = "bpf_object__reuse_map"

	pinFD, err := sys.ObjGet(m.pinPath, 0)
	if err != nil {
		errno := errnoFromError(err)
		if errno == unix.ENOENT {
			return nil
		}
		return &Error{Op: op, Errno: errno, Log: fmt.Sprintf("couldn't retrieve pinned map '%s': %s", m.pinPath, libbpfErrstr(errno))}
	}
	defer unix.Close(pinFD)

	if msg := mapReuseMismatch(m, pinFD); msg != "" {
		return &Error{Op: op, Errno: unix.EINVAL, Log: msg}
	}
	if err := BpfMapReuseFD(m, pinFD); err != nil {
		return err
	}
	m.pinned = true
	return nil
}

// mapReuseMismatch returns why the map fd cannot stand in for m, as
// libbpf's first warning, or "" when it can: its type, key and value
// sizes, max_entries, flags and map_extra must equal m's, where a device
// map's BPF_F_RDONLY_PROG, which the kernel reports but a definition rarely
// has, is ignored. An ARENA map compares the map_extra it is created with,
// 0, as mapCreateExtra describes. A failed info read refuses the map too.
func mapReuseMismatch(m *BpfMap, fd int) string {
	info, err := sys.MapInfoByFD(fd)
	if err != nil {
		return fmt.Sprintf("failed to get map info for map FD %d: %s", fd, libbpfErrstr(errnoFromError(err)))
	}

	flags := info.MapFlags
	if m.mapType == BPF_MAP_TYPE_DEVMAP || m.mapType == BPF_MAP_TYPE_DEVMAP_HASH {
		flags &^= unix.BPF_F_RDONLY_PROG
	}
	if BpfMapType(info.Type) == m.mapType &&
		info.KeySize == m.keySize &&
		info.ValueSize == m.valueSize &&
		info.MaxEntries == m.maxEntries &&
		flags == m.mapFlags &&
		info.MapExtra == mapCreateExtra(m) {
		return ""
	}
	return fmt.Sprintf("couldn't reuse pinned map at '%s': parameter mismatch", m.pinPath)
}

// mapCreateExtra returns the map_extra BPF_MAP_CREATE gets for m: its
// mapExtra, except for an ARENA map, whose map_extra is the user space
// address its arena must then be mapped at. A byte slice at an address of
// the caller's choice needs unsafe, so an ARENA map is created with 0 and
// its arena mapped where the kernel places it.
func mapCreateExtra(m *BpfMap) uint64 {
	if m.mapType == BPF_MAP_TYPE_ARENA {
		return 0
	}
	return m.mapExtra
}

// unpinLoadPins removes the pins of a failed BpfObjectLoad: it unpins each
// pinned map that was not reused, so a map the load created and pinned
// loses its pin, while one it took from its pin path, or one BpfMapReuseFD
// gave a kernel map, stays pinned, even when the load pinned it. Unpin
// errors are ignored.
func unpinLoadPins(obj *BpfObject) {
	for _, m := range obj.maps {
		if m.pinned && !m.reused {
			_ = BpfMapUnpin(m, nil)
		}
	}
}
