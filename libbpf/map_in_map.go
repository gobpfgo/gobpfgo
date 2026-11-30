// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: bpf_map_type__is_map_in_map, parse_btf_map_def, bpf_object__init_user_btf_map, bpf_map__inner_map, bpf_map__set_inner_map_fd, bpf_map__destroy

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"fmt"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	"golang.org/x/sys/unix"
)

// innerMapSuffix follows a map-in-map's name in the name of its inner map.
const innerMapSuffix = ".inner"

// bpfMapTypeIsMapInMap reports whether maps of type t hold other maps.
func bpfMapTypeIsMapInMap(t BpfMapType) bool {
	return t == BPF_MAP_TYPE_ARRAY_OF_MAPS || t == BPF_MAP_TYPE_HASH_OF_MAPS
}

// mapDefError is the open error for a map definition the open refuses, with
// libbpf's message as the log.
func mapDefError(errno unix.Errno, format string, args ...any) error {
	return &Error{Op: "bpf_object__open", Errno: errno, Log: fmt.Sprintf(format, args...)}
}

// parseMapValues reads the values member of the definition st of m, the
// member at index idx. Only a map-in-map or a program array may have one,
// as its last member, and not in an inner map's definition: its type is a
// zero-sized array of pointers, to a struct that is the inner map's
// definition for a map-in-map, or to a function prototype for a program
// array. Either way it makes the value size 4, the size of the descriptor
// the map stores, which a value_size or value member before it must have
// given too. A map-in-map's inner map definition becomes m.innerMap, named
// after m with innerMapSuffix and parsed with strict as m's definition is,
// which the open gives its own placeholder descriptor and the load creates
// before m.
//
// Each refusal is an *Error with libbpf's message: ENOTSUP for values in an
// inner map's definition or in another type of map, EINVAL for a values
// member that is not last, a value size other than 4, a type that is not a
// zero-sized array of pointers to a struct or a function prototype, and
// any refusal of the inner map's own definition, with its errno.
func parseMapValues(spec *btf.Spec, st *btf.Type, idx int, m *BpfMap, strict, isInner bool) error {
	name := m.name
	isMapInMap := bpfMapTypeIsMapInMap(m.mapType)
	isProgArray := m.mapType == BPF_MAP_TYPE_PROG_ARRAY
	desc := "prog-array value"
	if isMapInMap {
		desc = "map-in-map inner"
	}

	switch {
	case isInner:
		return mapDefError(unix.ENOTSUP, "map '%s': multi-level inner maps not supported.", name)
	case idx != len(st.Members)-1:
		return mapDefError(unix.EINVAL, "map '%s': 'values' member should be last.", name)
	case !isMapInMap && !isProgArray:
		return mapDefError(unix.ENOTSUP, "map '%s': should be map-in-map or prog-array.", name)
	case m.valueSize != 0 && m.valueSize != 4:
		return mapDefError(unix.EINVAL, "map '%s': conflicting value size %d != 4.", name, m.valueSize)
	}
	m.valueSize = 4

	member := st.Members[idx]
	t, err := spec.TypeByID(member.Type)
	if err != nil {
		return mapDefError(unix.EINVAL, "map '%s': %s type [%d] not found.", name, desc, member.Type)
	}
	if t.Kind != btf.KindArray || t.Array.Nelems != 0 {
		return mapDefError(unix.EINVAL, "map '%s': %s spec is not a zero-sized array.", name, desc)
	}
	t, _ = skipModsAndTypedefs(spec, t.Array.Type)
	if t == nil || t.Kind != btf.KindPtr {
		return mapDefError(unix.EINVAL, "map '%s': %s def is of unexpected kind %s.", name, desc, kindName(t))
	}
	t, _ = skipModsAndTypedefs(spec, t.SizeOrType)
	if isProgArray {
		if t == nil || t.Kind != btf.KindFuncProto {
			return mapDefError(unix.EINVAL, "map '%s': prog-array value def is of unexpected kind %s.", name, kindName(t))
		}
		return nil
	}
	if t == nil || t.Kind != btf.KindStruct {
		return mapDefError(unix.EINVAL, "map '%s': map-in-map inner def is of unexpected kind %s.", name, kindName(t))
	}

	inner := &BpfMap{name: name + innerMapSuffix, fd: -1, innerMapFD: -1}
	if err := parseBtfMapDef(spec, t, inner, strict, true); err != nil {
		return err
	}
	m.innerMap = inner
	return nil
}

// BpfMapInnerMap returns the inner map of the map-in-map m: the map the
// open made from the inner map definition in m's values member, named after
// m with ".inner". Its definition can be read with the map accessors; it is
// not one of the object's maps, has no descriptor BpfMapFD reports and is
// never created on its own.
//
// It returns nil without an error when m has no inner map: when its
// definition has none, after BpfMapSetInnerMapFD replaced it, after
// BpfObjectLoad created m, which destroys the inner map, and after
// BpfObjectClose. A map that is not an array or hash of maps, and a nil
// map, are EINVAL.
func BpfMapInnerMap(m *BpfMap) (*BpfMap, error) {
	if m == nil || !bpfMapTypeIsMapInMap(m.mapType) {
		return nil, &Error{Op: "bpf_map__inner_map", Errno: unix.EINVAL}
	}
	return m.innerMap, nil
}

// BpfMapSetInnerMapFD makes BpfObjectLoad create the map-in-map m with the
// map fd as its inner map template, in place of the inner map from m's
// definition, which it destroys. The kernel copies the template's type,
// sizes and flags when m is created; the caller keeps fd and must keep it
// open until then.
//
// It fails with EINVAL for a nil map, a map of a closed object and a map
// that is not an array or hash of maps, and once m has an inner map
// descriptor: after an earlier call, and after the prepare of BpfObjectPrepare
// or BpfObjectLoad created m from its inner map. It does not check whether m
// was created, so it succeeds after a prepare that did not create m.
func BpfMapSetInnerMapFD(m *BpfMap, fd int) error {
	const op = "bpf_map__set_inner_map_fd"

	switch {
	case m == nil || (m.obj != nil && m.obj.closed):
		return &Error{Op: op, Errno: unix.EINVAL}
	case !bpfMapTypeIsMapInMap(m.mapType):
		return &Error{Op: op, Errno: unix.EINVAL, Log: "error: unsupported map type"}
	case m.innerMapFD != -1:
		return &Error{Op: op, Errno: unix.EINVAL, Log: "error: inner_map_fd already specified"}
	}
	destroyInnerMap(m)
	m.innerMapFD = fd
	return nil
}

// destroyInnerMap closes the descriptor of m's inner map, its placeholder
// or the kernel map the load created, and drops the inner map.
func destroyInnerMap(m *BpfMap) {
	if m.innerMap == nil {
		return
	}
	closeMapFDs([]*BpfMap{m.innerMap})
	m.innerMap = nil
}

// destroyInnerMaps destroys the inner map of each of maps. The object's
// close and a failed open destroy them; a failed load leaves them, as
// closeLoadFDs leaves them.
func destroyInnerMaps(maps []*BpfMap) {
	for _, m := range maps {
		destroyInnerMap(m)
	}
}
