// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package bpf

import "github.com/gobpfgo/gobpfgo/libbpf"

// Map is one map of an Object.
//
// A Map keeps its Object but owns nothing: the Object owns the core map and
// its descriptor. After the Object is closed, every Map method with an error
// result returns ErrClosed and the accessors return a zero value, -1 for FD
// and false for IsPinned. Pins on bpffs outlive the Object.
//
// The element operations, Lookup, Update, Delete, LookupAndDelete and
// NextKey, may run on several goroutines at once while the Object is loaded:
// each reads the descriptor and the sizes and writes only the buffers the
// caller passes. Every other call is exclusive, the setters on the map, the
// Object's Prepare, Load, Pin and Close among them: none may run while
// another call on the Object or its children is in flight. Object states the
// rule for the Object as a whole.
type Map struct {
	m   *libbpf.BpfMap
	obj *Object
}

// live returns the core map, or nil for a nil Map or a closed Object. The
// core accessors return their zero value for nil.
func (m *Map) live() *libbpf.BpfMap {
	if m == nil || m.obj.closed {
		return nil
	}
	return m.m
}

// isClosed reports whether the Map's Object is closed. A nil Map is not
// closed; its methods pass nil to the core, which rejects it.
func (m *Map) isClosed() bool {
	return m != nil && m.obj.closed
}

// Name returns the map name. See libbpf.BpfMapName for the names of the
// internal data maps.
func (m *Map) Name() string {
	return libbpf.BpfMapName(m.live())
}

// Type returns the map type.
func (m *Map) Type() libbpf.BpfMapType {
	return libbpf.BpfMapTypeOf(m.live())
}

// KeySize returns the key size in bytes.
func (m *Map) KeySize() uint32 {
	return libbpf.BpfMapKeySize(m.live())
}

// ValueSize returns the value size in bytes.
func (m *Map) ValueSize() uint32 {
	return libbpf.BpfMapValueSize(m.live())
}

// MaxEntries returns the maximum number of entries.
func (m *Map) MaxEntries() uint32 {
	return libbpf.BpfMapMaxEntries(m.live())
}

// SetMaxEntries sets the maximum number of entries Prepare, or the prepare
// Load runs, creates the map with, which MaxEntries then returns. A ring
// buffer or user ring buffer map rounds it up as the open rounds its
// declared size, to a power-of-2 multiple of the page size, and a perf
// event array set to 0 gets an entry per possible CPU. It returns ErrClosed
// after the Object is closed and the core *libbpf.Error otherwise: EBUSY
// after ReuseFD and once Prepare or Load has run, even a failed one. See
// libbpf.BpfMapSetMaxEntries.
func (m *Map) SetMaxEntries(maxEntries uint32) error {
	if m.isClosed() {
		return ErrClosed
	}
	return libbpf.BpfMapSetMaxEntries(m.live(), maxEntries)
}

// Flags returns the BPF_F_* map flags.
func (m *Map) Flags() uint32 {
	return libbpf.BpfMapMapFlags(m.live())
}

// MapExtra returns the map_extra the map is created with: the definition's
// map_extra, the value SetMapExtra set, or the one of the kernel map
// ReuseFD gave the map. A bloom filter reads it as its number of hash
// functions and an arena as its address in user space. See
// libbpf.BpfMapMapExtra.
func (m *Map) MapExtra() uint64 {
	return libbpf.BpfMapMapExtra(m.live())
}

// SetMapExtra sets the map_extra Prepare, or the prepare Load runs, passes
// to BPF_MAP_CREATE for the map; an ARENA map is created without it. It
// returns ErrClosed after the Object is closed and the core *libbpf.Error
// otherwise: EBUSY after ReuseFD and once Prepare or Load has run, even a
// failed one. See libbpf.BpfMapSetMapExtra.
func (m *Map) SetMapExtra(mapExtra uint64) error {
	if m.isClosed() {
		return ErrClosed
	}
	return libbpf.BpfMapSetMapExtra(m.live(), mapExtra)
}

// NumaNode returns the NUMA node the map is created on: the definition's
// numa_node or the value SetNumaNode set. The kernel reads it only when
// Flags has BPF_F_NUMA_NODE. See libbpf.BpfMapNumaNode.
func (m *Map) NumaNode() uint32 {
	return libbpf.BpfMapNumaNode(m.live())
}

// SetNumaNode sets the NUMA node Prepare, or the prepare Load runs, passes
// to BPF_MAP_CREATE for the map; with BPF_F_NUMA_NODE the kernel refuses a
// node that is not online with EINVAL. It returns ErrClosed after the
// Object is closed and the core *libbpf.Error otherwise, with the errors
// of SetMapExtra. See libbpf.BpfMapSetNumaNode.
func (m *Map) SetNumaNode(numaNode uint32) error {
	if m.isClosed() {
		return ErrClosed
	}
	return libbpf.BpfMapSetNumaNode(m.live(), numaNode)
}

// Autocreate reports whether Prepare, or the prepare Load runs, creates
// the map. It is true after the open, except for the first map of a
// struct_ops section whose name starts with '?', and SetAutocreate changes
// it. See libbpf.BpfMapAutocreate.
func (m *Map) Autocreate() bool {
	return libbpf.BpfMapAutocreate(m.live())
}

// SetAutocreate sets whether Prepare, or the prepare Load runs, creates
// the map. A map left out keeps its placeholder descriptor, gets no pin,
// and fails the load of a program that reaches it. It returns ErrClosed
// after the Object is closed and the core *libbpf.Error otherwise: EBUSY
// after ReuseFD and once Prepare or Load has run, even a failed one. See
// libbpf.BpfMapSetAutocreate.
func (m *Map) SetAutocreate(autocreate bool) error {
	if m.isClosed() {
		return ErrClosed
	}
	return libbpf.BpfMapSetAutocreate(m.live(), autocreate)
}

// Autoattach reports whether a struct_ops map is marked for registration
// by an attach of the whole object; the open marks every struct_ops map
// and no other map. Nothing in the layer or the core reads the mark:
// AttachStructOps registers a map whatever its mark. See
// libbpf.BpfMapAutoattach.
func (m *Map) Autoattach() bool {
	return libbpf.BpfMapAutoattach(m.live())
}

// SetAutoattach marks or unmarks a struct_ops map, as Autoattach
// describes, in any state of the Object. It returns ErrClosed after the
// Object is closed and the core *libbpf.Error otherwise, EINVAL for a map
// that is not a struct_ops map. See libbpf.BpfMapSetAutoattach.
func (m *Map) SetAutoattach(autoattach bool) error {
	if m.isClosed() {
		return ErrClosed
	}
	return libbpf.BpfMapSetAutoattach(m.live(), autoattach)
}

// BtfKeyTypeID returns the BTF type ID of the key, or zero without one.
func (m *Map) BtfKeyTypeID() uint32 {
	return libbpf.BpfMapBtfKeyTypeID(m.live())
}

// BtfValueTypeID returns the BTF type ID of the value, or zero without one.
func (m *Map) BtfValueTypeID() uint32 {
	return libbpf.BpfMapBtfValueTypeID(m.live())
}

// IsInternal reports whether the map is an internal map the object created
// for a .data, .rodata, .bss or .percpu section or for the .kconfig externs,
// rather than a .maps definition.
func (m *Map) IsInternal() bool {
	return libbpf.BpfMapIsInternal(m.live())
}

// FD returns the map descriptor: the one Load created, or for a map given
// an existing map with ReuseFD, that map, already before Load. Both take the
// number of the placeholder descriptor the open reserved for the map, and a
// map the load did not create keeps the placeholder, which FD returns. It
// is -1 for any other map before Load, after a failed Load, which closed
// the descriptors, and after the Object is closed. The descriptor belongs
// to the Object. See libbpf.BpfMapFD.
func (m *Map) FD() int {
	return libbpf.BpfMapFD(m.live())
}

// Info returns the metadata the kernel reports for the map behind FD: its
// type, kernel id and name, sizes, flags, BTF ids and map_extra, and, for a
// frozen array such as a loaded .rodata map, its hash. It returns
// ErrClosed after the Object is closed and the core *libbpf.Error
// otherwise. A nil Map, or one without a descriptor, before Prepare or Load
// or after a failed Load, goes to the core as -1, which the kernel refuses
// with EBADFD, and a map the Load did not create, which holds a
// placeholder, is the kernel's EINVAL. See libbpf.BpfMapInfoByFD.
func (m *Map) Info() (*libbpf.BpfMapInfo, error) {
	if m.isClosed() {
		return nil, ErrClosed
	}
	return libbpf.BpfMapInfoByFD(m.FD())
}

// Lookup copies the value stored for key into value. key must be KeySize
// bytes; value must be ValueSize bytes, or one 8-byte aligned slot per
// possible CPU for a per-CPU map without a CPU flag. It returns ErrClosed
// after the Object is closed and the core *libbpf.Error otherwise. Before
// Load that is ENOENT, unless ReuseFD gave the map a descriptor. Once Load
// has run, a map the Load did not create is the kernel's EINVAL for its
// placeholder descriptor, a map after a failed Load, which has no
// descriptor, is EINVAL, and so is a buffer of the wrong size. A missing key
// is the kernel's ENOENT. See libbpf.BpfMapLookupElem.
func (m *Map) Lookup(key, value []byte, flags uint64) error {
	if m.isClosed() {
		return ErrClosed
	}
	return libbpf.BpfMapLookupElem(m.live(), key, value, flags)
}

// Update stores value for key. key and value follow the sizes of Lookup, and
// flags is BPF_ANY, BPF_NOEXIST or BPF_EXIST, possibly with other BPF_F_*
// bits. A queue or stack map takes an empty key and pushes value. It returns
// ErrClosed after the Object is closed and the core *libbpf.Error otherwise,
// with the errors of Lookup for the map state and the kernel errno of a
// failed update, such as EEXIST for BPF_NOEXIST on an existing key or EPERM
// for a frozen map. See libbpf.BpfMapUpdateElem.
func (m *Map) Update(key, value []byte, flags uint64) error {
	if m.isClosed() {
		return ErrClosed
	}
	return libbpf.BpfMapUpdateElem(m.live(), key, value, flags)
}

// Delete removes key, which must be KeySize bytes. It returns ErrClosed
// after the Object is closed and the core *libbpf.Error otherwise, with the
// errors of Lookup for the map state and the kernel errno of a failed
// delete, such as ENOENT for a missing key or EINVAL for an array map. See
// libbpf.BpfMapDeleteElem.
func (m *Map) Delete(key []byte, flags uint64) error {
	if m.isClosed() {
		return ErrClosed
	}
	return libbpf.BpfMapDeleteElem(m.live(), key, flags)
}

// LookupAndDelete copies the value stored for key into value and removes
// the element in one step. key and value follow the sizes of Lookup; a queue
// or stack map takes an empty key and pops its next element. It returns
// ErrClosed after the Object is closed and the core *libbpf.Error otherwise,
// with the errors of Lookup; a kernel older than 5.14 returns ENOTSUPP (524)
// for a map other than a queue or stack. See
// libbpf.BpfMapLookupAndDeleteElem.
func (m *Map) LookupAndDelete(key, value []byte, flags uint64) error {
	if m.isClosed() {
		return ErrClosed
	}
	return libbpf.BpfMapLookupAndDeleteElem(m.live(), key, value, flags)
}

// NextKey copies the key that follows curKey into nextKey; an empty curKey
// asks for the first key. Both are KeySize bytes, curKey unless it is empty.
// After the last key it returns the core ENOENT error. It returns ErrClosed
// after the Object is closed and the core *libbpf.Error otherwise, with the
// errors of Lookup for the map state. See libbpf.BpfMapGetNextKey.
func (m *Map) NextKey(curKey, nextKey []byte) error {
	if m.isClosed() {
		return ErrClosed
	}
	return libbpf.BpfMapGetNextKey(m.live(), curKey, nextKey)
}

// InitialValue returns the initial value of an internal data or .kconfig
// map, ValueSize bytes, or nil for a .maps definition. Before Load the
// bytes alias the Object's buffer, and changing them changes what Load
// writes into the map. Once Load has created and populated the map it
// returns another slice, so fetch it again: for a map created with
// BPF_F_MMAPABLE it is the kernel map's memory, shared with the programs,
// writable for .data and .bss and read-only for .rodata and .kconfig, whose
// bytes must not be written; a per-CPU data map returns a read-only copy
// and any other internal map nil. A map Load skipped or did not reach, and
// one ReuseFD gave a kernel map before Load, keep the Object's buffer. The
// slice from before Load no longer affects a map Load populated. A failed Load keeps
// what it mapped. Close unmaps and releases everything, and InitialValue
// returns nil from then on, so do not use a slice it returned earlier after
// Close. The ARENA map's initial value is the Object's global __arena
// variables before Load and, once Load mapped the arena, the start of the
// arena's live memory. See libbpf.BpfMapInitialValue.
func (m *Map) InitialValue() []byte {
	return libbpf.BpfMapInitialValue(m.live())
}

// SetInitialValue replaces the initial value of an internal data map with a
// copy of data, which must be ValueSize bytes, so Load writes it into the
// map; for the ARENA map, data replaces the global __arena variables and
// must be their size. It returns ErrClosed after the Object is closed and the core
// *libbpf.Error otherwise: EBUSY for every map after ReuseFD or once Load
// has run, even a failed one, and before that EINVAL for a .maps
// definition, the .kconfig map or data of another size. After Load, write a
// .data or .bss value through InitialValue. See
// libbpf.BpfMapSetInitialValue.
func (m *Map) SetInitialValue(data []byte) error {
	if m.isClosed() {
		return ErrClosed
	}
	return libbpf.BpfMapSetInitialValue(m.live(), data)
}

// SetPinPath stores the path Pin and Unpin use when called with nil; a nil
// path clears it. It does not touch bpffs. It returns ErrClosed after the
// Object is closed.
func (m *Map) SetPinPath(path *string) error {
	if m.isClosed() {
		return ErrClosed
	}
	return libbpf.BpfMapSetPinPath(m.live(), path)
}

// PinPath returns the stored pin path, set by SetPinPath or by a Pin with a
// path, or an empty string. Unpin keeps it.
func (m *Map) PinPath() string {
	return libbpf.BpfMapPinPath(m.live())
}

// Pin pins the loaded map on bpffs at path, or at the stored pin path when
// path is nil. It returns ErrClosed after the Object is closed and the core
// *libbpf.Error otherwise. See libbpf.BpfMapPin.
func (m *Map) Pin(path *string) error {
	if m.isClosed() {
		return ErrClosed
	}
	return libbpf.BpfMapPin(m.live(), path)
}

// Unpin removes the map's pin at path, or at the stored pin path when path
// is nil. The map descriptor stays open. It returns ErrClosed after the
// Object is closed and the core *libbpf.Error otherwise.
func (m *Map) Unpin(path *string) error {
	if m.isClosed() {
		return ErrClosed
	}
	return libbpf.BpfMapUnpin(m.live(), path)
}

// IsPinned reports whether Pin pinned the map. It returns false after the
// Object is closed, even though the bpffs pin remains.
func (m *Map) IsPinned() bool {
	return libbpf.BpfMapIsPinned(m.live())
}

// AttachStructOps registers a loaded struct_ops map with the kernel, through
// a BPF_STRUCT_OPS link for a map of a .struct_ops.link section and through
// the map's value otherwise; destroying the Link unregisters it. The Object
// must stay open until then. It returns ErrClosed after the Object is
// closed and the core *libbpf.Error otherwise. See
// libbpf.BpfMapAttachStructOps.
func (m *Map) AttachStructOps() (*Link, error) {
	if m.isClosed() {
		return nil, ErrClosed
	}
	return newLink(libbpf.BpfMapAttachStructOps(m.live()))
}

// AttachCgroupOpts attaches a loaded struct_ops map of a .struct_ops.link
// section to the cgroup v2 directory cgroupFD through a BPF_STRUCT_OPS
// link, with the placement, flags and expected revision in opts, which may
// be nil. The caller keeps cgroupFD and owns the Link, which Destroy
// detaches. Only a struct_ops type the kernel attaches to cgroups makes a
// cgroup link: a kernel that has such types refuses any other with EINVAL,
// and a kernel before Linux 7.4 ignores the target and registers the map
// for the whole system. It returns ErrClosed after the Object is closed
// and the core *libbpf.Error otherwise. See libbpf.BpfMapAttachCgroupOpts.
func (m *Map) AttachCgroupOpts(cgroupFD int, opts *libbpf.BpfCgroupOpts) (*Link, error) {
	if m.isClosed() {
		return nil, ErrClosed
	}
	return newLink(libbpf.BpfMapAttachCgroupOpts(m.live(), cgroupFD, opts))
}

// ReuseFD makes Load use the existing kernel map fd instead of creating
// this map. The map's placeholder descriptor number now refers to that map,
// through a duplicate the Object owns, and the caller keeps fd. Call it
// before Load. It returns ErrClosed after the Object is closed and the core
// *libbpf.Error otherwise. See libbpf.BpfMapReuseFD.
func (m *Map) ReuseFD(fd int) error {
	if m.isClosed() {
		return ErrClosed
	}
	return libbpf.BpfMapReuseFD(m.live(), fd)
}

// InnerMap returns the inner map of a map-in-map: the template the open
// made from the values member of its definition, named after the map with
// ".inner". Its definition can be read, and changed with the Map setters,
// until Load; it is not one of Maps, has no descriptor and is never created
// on its own. Each call returns a new Map for the same core map, governed
// by the outer map's Object: after Close its methods return ErrClosed and
// its accessors a zero value. Once SetInnerMapFD or Load dropped the inner
// map, a Map returned earlier no longer affects the load.
//
// It returns nil and no error when the map has no inner map: without one
// in its definition, after SetInnerMapFD, and after Load created the map.
// It returns ErrClosed after the Object is closed and the core
// *libbpf.Error otherwise, EINVAL for a map that is not an array or hash of
// maps. See libbpf.BpfMapInnerMap.
func (m *Map) InnerMap() (*Map, error) {
	if m.isClosed() {
		return nil, ErrClosed
	}
	inner, err := libbpf.BpfMapInnerMap(m.live())
	if inner == nil {
		return nil, err
	}
	return &Map{m: inner, obj: m.obj}, err
}

// SetInnerMapFD makes Load create the map-in-map with the map fd as its
// inner map template, in place of the inner map of its definition, which
// it drops. The caller keeps fd and must keep it open until Load. It
// returns ErrClosed after the Object is closed and the core *libbpf.Error
// otherwise: EINVAL for a map that is not an array or hash of maps and
// once the map has an inner map descriptor, after an earlier call or once
// Prepare or Load created the map from its inner map. See
// libbpf.BpfMapSetInnerMapFD.
func (m *Map) SetInnerMapFD(fd int) error {
	if m.isClosed() {
		return ErrClosed
	}
	return libbpf.BpfMapSetInnerMapFD(m.live(), fd)
}
