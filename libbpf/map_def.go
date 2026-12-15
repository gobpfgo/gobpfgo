// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: get_map_field_int, get_map_field_long, pathname_concat, build_map_pin_path, enum libbpf_pin_type, bpf_map__map_extra, bpf_map__set_map_extra, bpf_map__numa_node, bpf_map__set_numa_node, bpf_map__set_max_entries

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"github.com/gobpfgo/gobpfgo/internal/btf"
	"golang.org/x/sys/unix"
)

// The values of a map definition's pinning member, as bpf_helpers.h names
// them for BPF programs.
const (
	libbpfPinNone   uint32 = 0
	libbpfPinByName uint32 = 1
)

// bpfFSDefaultPath is the pin root of LIBBPF_PIN_BY_NAME maps when the
// caller gives no BpfObjectOpenOpts.PinRootPath.
const bpfFSDefaultPath = "/sys/fs/bpf"

// getMapFieldInt reads the integer that member of the map definition of
// mapName encodes: the member is a pointer to an array whose element count
// is the value, as bpf_helpers.h's __uint and __type sizes write it.
// Modifiers and typedefs are skipped. A member of another shape is EINVAL
// with libbpf's message.
func getMapFieldInt(spec *btf.Spec, mapName string, member btf.Member) (uint32, error) {
	t, _ := skipModsAndTypedefs(spec, member.Type)
	if t == nil || t.Kind != btf.KindPtr {
		return 0, mapDefError(unix.EINVAL, "map '%s': attr '%s': expected PTR, got %s.", mapName, member.Name, kindName(t))
	}
	arr, err := spec.TypeByID(t.SizeOrType)
	if err != nil {
		return 0, mapDefError(unix.EINVAL, "map '%s': attr '%s': type [%d] not found.", mapName, member.Name, t.SizeOrType)
	}
	if arr.Kind != btf.KindArray || arr.Array == nil {
		return 0, mapDefError(unix.EINVAL, "map '%s': attr '%s': expected ARRAY, got %s.", mapName, member.Name, kindName(arr))
	}
	return arr.Array.Nelems, nil
}

// getMapFieldLong reads the 64-bit value that member of the map definition
// of mapName encodes: a pointer as getMapFieldInt reads it, or an enum or
// enum64 of exactly one value, as bpf_helpers.h's __ulong writes it. A
// 32-bit enum value is sign-extended when the enum is signed and
// zero-extended when it is not. A member of another shape, or an enum
// with more or fewer values, is EINVAL with libbpf's message.
func getMapFieldLong(spec *btf.Spec, mapName string, member btf.Member) (uint64, error) {
	t, _ := skipModsAndTypedefs(spec, member.Type)
	if t != nil && t.Kind == btf.KindPtr {
		v, err := getMapFieldInt(spec, mapName, member)
		return uint64(v), err
	}
	if t == nil || (t.Kind != btf.KindEnum && t.Kind != btf.KindEnum64) {
		return 0, mapDefError(unix.EINVAL, "map '%s': attr '%s': expected ENUM or ENUM64, got %s.", mapName, member.Name, kindName(t))
	}
	if t.Vlen != 1 {
		return 0, mapDefError(unix.EINVAL, "map '%s': attr '%s': invalid __ulong", mapName, member.Name)
	}
	if t.Kind == btf.KindEnum {
		return btf.EnumValue(t, t.Enums[0]), nil
	}
	return t.Enum64s[0].Value, nil
}

// pathnameConcat joins path and name with one slash, without cleaning
// either, and fails with ENAMETOOLONG when the result would not fit in a
// PATH_MAX buffer with its terminating NUL.
func pathnameConcat(path, name string) (string, error) {
	joined := path + "/" + name
	if len(joined) >= unix.PathMax {
		return "", unix.ENAMETOOLONG
	}
	return joined, nil
}

// buildMapPinPath gives a map whose definition asks for LIBBPF_PIN_BY_NAME
// its pin path: pinRootPath, or /sys/fs/bpf when it is nil, a slash and the
// map's name. A path of PATH_MAX bytes or more is ENAMETOOLONG.
func buildMapPinPath(m *BpfMap, pinRootPath *string) error {
	root := bpfFSDefaultPath
	if pinRootPath != nil {
		root = *pinRootPath
	}
	path, err := pathnameConcat(root, BpfMapName(m))
	if err != nil {
		return mapDefError(unix.ENAMETOOLONG, "map '%s': couldn't build pin path.", m.name)
	}
	m.pinPath = path
	return nil
}

// BpfMapMapExtra returns the map's map_extra: the value of the definition's
// map_extra member, the value BpfMapSetMapExtra set, or the one of the
// kernel map BpfMapReuseFD gave the map, which BpfObjectLoad also takes for
// a pinned map it reuses. Its meaning depends on the map type: a bloom
// filter's number of hash functions, or an arena's address in user space.
// It is 0 for a nil map.
func BpfMapMapExtra(m *BpfMap) uint64 {
	if m == nil {
		return 0
	}
	return m.mapExtra
}

// BpfMapSetMapExtra sets the map_extra the prepare passes to
// BPF_MAP_CREATE for the map. The kernel takes a nonzero value only for a
// bloom filter, since Linux 5.16, and an arena. An ARENA map is created
// without it, so its arena is mapped where the kernel places it.
//
// It fails with EBUSY once the map counts as created: after BpfMapReuseFD,
// and once BpfObjectPrepare or BpfObjectLoad has run, even when it failed.
// It fails with EINVAL for a nil map and for a map of a closed object.
func BpfMapSetMapExtra(m *BpfMap, mapExtra uint64) error {
	const op = "bpf_map__set_map_extra"

	if err := checkMapDefSet(op, m); err != nil {
		return err
	}
	m.mapExtra = mapExtra
	return nil
}

// BpfMapNumaNode returns the NUMA node of the map: the value of the
// definition's numa_node member, or the one BpfMapSetNumaNode set. The
// kernel places the map on that node only when the map flags have
// BPF_F_NUMA_NODE. It is 0 for a nil map.
func BpfMapNumaNode(m *BpfMap) uint32 {
	if m == nil {
		return 0
	}
	return m.numaNode
}

// BpfMapSetNumaNode sets the NUMA node BpfObjectLoad passes to
// BPF_MAP_CREATE for the map. The kernel reads it only when the map flags
// have BPF_F_NUMA_NODE, and then refuses a node that is not online with
// EINVAL.
//
// It fails with EBUSY once the map counts as created, and with EINVAL for a
// nil map and for a map of a closed object, as BpfMapSetMapExtra does.
func BpfMapSetNumaNode(m *BpfMap, numaNode uint32) error {
	const op = "bpf_map__set_numa_node"

	if err := checkMapDefSet(op, m); err != nil {
		return err
	}
	m.numaNode = numaNode
	return nil
}

// BpfMapSetMaxEntries sets the maximum number of entries the prepare
// passes to BPF_MAP_CREATE for the map, which BpfMapMaxEntries then
// returns. A ring buffer or user ring buffer map takes maxEntries rounded
// up as the open rounds its declared size: to the smallest power-of-2
// multiple of the page size that holds it, with 0 kept, so the kernel
// refuses a map whose size was never set, and a size above every such
// multiple that fits in 32 bits kept for the kernel to refuse. A perf event
// array set to 0 gets an entry per possible CPU at the load, as one
// declared without entries does.
//
// It fails with EBUSY once the map counts as created, and with EINVAL for a
// nil map and for a map of a closed object, as BpfMapSetMapExtra does. The
// inner map BpfMapInnerMap returns has no object, so neither check applies
// to it, and the load creates it with the size set.
func BpfMapSetMaxEntries(m *BpfMap, maxEntries uint32) error {
	const op = "bpf_map__set_max_entries"

	if err := checkMapDefSet(op, m); err != nil {
		return err
	}
	m.maxEntries = maxEntries
	if mapIsRingbuf(m.mapType) {
		m.maxEntries = adjustRingbufSz(maxEntries, uint32(unix.Getpagesize()))
	}
	return nil
}

// checkMapDefSet checks that the definition of m may still change for the
// setter op: EINVAL for a nil map and a map of a closed object, and EBUSY
// once the map counts as created.
func checkMapDefSet(op string, m *BpfMap) error {
	if m == nil || (m.obj != nil && m.obj.closed) {
		return &Error{Op: op, Errno: unix.EINVAL}
	}
	if mapIsCreated(m) {
		return &Error{Op: op, Errno: unix.EBUSY}
	}
	return nil
}
