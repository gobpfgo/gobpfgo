// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: bpf_map__name, bpf_map__is_internal, bpf_map__type, bpf_map__key_size, bpf_map__value_size, bpf_map__max_entries, bpf_map__map_flags, bpf_map__btf_key_type_id, bpf_map__btf_value_type_id, bpf_map__pin_path, bpf_map__fd, bpf_map__autocreate, bpf_map__set_autocreate, bpf_map__autoattach, bpf_map__set_autoattach, bpf_map__lookup_elem, bpf_map__update_elem, bpf_map__delete_elem, bpf_map__lookup_and_delete_elem, bpf_map__get_next_key, bpf_map__initial_value, bpf_map__set_initial_value, validate_map_op, map_is_created, map_is_ringbuf, adjust_ringbuf_sz

package libbpf

import (
	"fmt"
	"math"

	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// BpfMap is a map parsed from an object. It carries the definition metadata
// from the ELF and BTF sections; the load step adds the kernel descriptor.
type BpfMap struct {
	// obj is the object that opened the map. Its load state decides
	// whether the map counts as created.
	obj *BpfObject

	name       string
	symbolName string

	// An internal map records its section name and ELF index, and the
	// initial value written into the map after creation: the section image,
	// or the extern values for .kconfig. The ARENA map's initial value is
	// the object's copy of the global __arena variables until the load
	// copies it into the mapped arena.
	realName     string
	libbpfType   libbpfMapType
	secIdx       int
	initialValue []byte

	// arenaPtrs are the pointers the global __arena variables of an
	// ARENA map store in each other, which the load turns into addresses
	// in the mapped arena, as patchArenaPtrs describes.
	arenaPtrs []arenaPtr

	mapType        BpfMapType
	keySize        uint32
	valueSize      uint32
	maxEntries     uint32
	mapFlags       uint32
	btfKeyTypeID   uint32
	btfValueTypeID uint32

	// numaNode and mapExtra go to BPF_MAP_CREATE, except an ARENA map's
	// mapExtra. pinning is the definition's pinning member, which the
	// linker compares; the open turns LIBBPF_PIN_BY_NAME into pinPath,
	// which the load reuses a map at, or pins the map at after it creates
	// it. pinned is set while the map is pinned at pinPath.
	numaNode uint32
	mapExtra uint64
	pinning  uint32
	pinPath  string
	pinned   bool
	reused   bool

	// autocreate is set when the load creates the map; the open sets it
	// and BpfMapSetAutocreate changes it. The load clears it for a map the
	// kernel cannot use. fd is the map's descriptor from the open on: a
	// placeholder memfd until the load creates the map on its number, or
	// -1 once a failed load or BpfObjectClose closed it.
	autocreate bool
	fd         int

	// autoattach is the flag of BpfMapSetAutoattach, set by the open for
	// the struct_ops maps of struct_ops sections. Nothing reads it.
	autoattach bool

	// funcPtrs are the pointers to .text functions in a read-only data
	// map's section, a slice of the object's, sorted by offset. A program
	// with callx that loads the map gets its own copy, with the offsets of
	// the functions in that program.
	funcPtrs []funcPtr

	// A struct_ops map is a variable of a struct_ops section: secIdx is
	// that section and secOffset the variable's offset in it, and stOps
	// holds its local value and programs. The load sets
	// btfVmlinuxValueTypeID to the kernel's value type and modBTFFD to the
	// descriptor of the module BTF that defines it, or -1 for vmlinux;
	// valueSize becomes the kernel value's size. A map of the .maps section
	// has secIdx and secOffset too, and btfVarIdx, the index of its
	// variable in the .maps DATASEC.
	secOffset             uint32
	btfVarIdx             int
	stOps                 *structOps
	btfVmlinuxValueTypeID uint32
	modBTFFD              int

	// mmaped is the memory the load mapped for the map, which
	// BpfMapInitialValue returns from then on and BpfObjectClose unmaps:
	// an ARENA map's arena, the kernel value of an internal map created
	// with BPF_F_MMAPABLE, or a read-only copy of a per-CPU data map's
	// initial value. Before that the initial value is the object's buffer.
	// noInitialValue is set when the load populated an internal map it
	// does not map, which has no initial value from then on; initialValue
	// keeps the bytes for the programs' copies of maps with function
	// pointers.
	mmaped         []byte
	noInitialValue bool

	// innerMap is a map-in-map's inner map, which the open makes from the
	// definition's values member with its own placeholder descriptor. It
	// is not one of the object's maps and has no object. The load creates
	// it right before the map, passes its descriptor as innerMapFD and
	// destroys it once the map is created; BpfMapSetInnerMapFD destroys it
	// and sets the caller's descriptor instead, which the map does not
	// own. innerMapFD is -1 until either happens, and keeps the number of
	// the destroyed inner map afterwards.
	innerMap   *BpfMap
	innerMapFD int

	// initMapSlots and initProgSlots are the slots the values member of a
	// map-in-map's or program array's definition initializes, by index,
	// which the open reads from the .maps relocations: the object's maps
	// for a map-in-map, its entry-point programs for a program array, nil
	// for a slot the definition leaves empty. The load writes the map
	// slots when it creates the map and the program slots once it loaded
	// the programs, and drops them; a map-in-map the load reuses, which it
	// does not write, keeps them until BpfObjectClose.
	initMapSlots  []*BpfMap
	initProgSlots []*BpfProgram
}

// BpfMapName returns the name declared in the map definition, or an empty
// string when the map is unnamed.
//
// A global data map is named after its object and section, such as
// "my_objec.data", which is also its kernel name. A custom data section such
// as ".data.custom" and a per-CPU data section such as ".percpu" use the
// section name, because the kernel name may be cut to 15 characters.
func BpfMapName(m *BpfMap) string {
	if m == nil {
		return ""
	}
	if mapUsesRealName(m) {
		return m.realName
	}
	return m.name
}

// BpfMapIsInternal reports whether m is an internal map that the object
// created for a .data, .rodata, .bss or .percpu section or for the .kconfig
// externs, rather than a map defined in the .maps section.
func BpfMapIsInternal(m *BpfMap) bool {
	if m == nil {
		return false
	}
	return m.libbpfType != libbpfMapUnspec
}

// BpfMapTypeOf returns the map type declared in the definition.
//
// The accessor has the Of suffix because BpfMapType is the Go type name. The
// value is the enum bpf_map_type from linux/bpf.h.
func BpfMapTypeOf(m *BpfMap) BpfMapType {
	if m == nil {
		return 0
	}
	return m.mapType
}

// BpfMapKeySize returns the key size in bytes.
func BpfMapKeySize(m *BpfMap) uint32 {
	if m == nil {
		return 0
	}
	return m.keySize
}

// BpfMapValueSize returns the value size in bytes. A struct_ops map has
// its local struct's size after open and the kernel value's size once
// BpfObjectLoad prepared it.
func BpfMapValueSize(m *BpfMap) uint32 {
	if m == nil {
		return 0
	}
	return m.valueSize
}

// BpfMapMaxEntries returns the maximum number of entries: the declared one,
// the one BpfMapSetMaxEntries set or the one of the kernel map
// BpfMapReuseFD gave the map. For a ring buffer or user ring buffer map the
// open and BpfMapSetMaxEntries round the size up to the smallest
// power-of-2 multiple of the page size that holds it. A perf event array
// with 0 gets an entry per possible CPU when the prepare creates it.
func BpfMapMaxEntries(m *BpfMap) uint32 {
	if m == nil {
		return 0
	}
	return m.maxEntries
}

// mapIsRingbuf reports whether mapType is a ring buffer or a user ring
// buffer, whose size the kernel requires to be a power-of-2 multiple of the
// page size.
func mapIsRingbuf(mapType BpfMapType) bool {
	return mapType == BPF_MAP_TYPE_RINGBUF || mapType == BPF_MAP_TYPE_USER_RINGBUF
}

// adjustRingbufSz returns the max_entries the open gives a ring buffer map
// declared with sz bytes, on a machine with pages of pageSize bytes, a
// power of two. A power-of-2 multiple of pageSize stays as it is, and so
// does 0, so the kernel refuses a map whose size was never set. Any other
// size becomes the smallest power-of-2 multiple of pageSize larger than
// it. A size larger than every such multiple that fits in 32 bits stays as
// it is, for the kernel to refuse.
func adjustRingbufSz(sz, pageSize uint32) uint32 {
	if sz == 0 {
		return 0
	}
	if sz%pageSize == 0 && isPowOf2(sz/pageSize) {
		return sz
	}
	for mul := uint32(1); mul <= math.MaxUint32/pageSize; mul <<= 1 {
		if mul*pageSize > sz {
			return mul * pageSize
		}
	}
	return sz
}

// isPowOf2 reports whether x is a power of two.
func isPowOf2(x uint32) bool {
	return x != 0 && x&(x-1) == 0
}

// BpfMapMapFlags returns the BPF_F_* flags from the map definition.
func BpfMapMapFlags(m *BpfMap) uint32 {
	if m == nil {
		return 0
	}
	return m.mapFlags
}

// BpfMapBtfKeyTypeID returns the BTF type ID of the map key, or zero when the
// definition has no BTF key type.
func BpfMapBtfKeyTypeID(m *BpfMap) uint32 {
	if m == nil {
		return 0
	}
	return m.btfKeyTypeID
}

// BpfMapBtfValueTypeID returns the BTF type ID of the map value, or zero when
// the definition has no BTF value type.
func BpfMapBtfValueTypeID(m *BpfMap) uint32 {
	if m == nil {
		return 0
	}
	return m.btfValueTypeID
}

// BpfMapFD returns the map descriptor once the map counts as created: after
// BpfObjectPrepare or BpfObjectLoad ran, or BpfMapReuseFD gave it a kernel
// map. Before that it returns -1, although the map already holds the
// descriptor number it will keep: the open gives every map a placeholder
// memfd named libbpf-placeholder-fd, and the prepare creates the kernel map
// on that number. A map the prepare did not create, because
// BpfMapSetAutocreate turned it off or the kernel cannot use it, such as a
// per-CPU data map on a kernel without global per-CPU data, keeps the
// placeholder, and BpfMapFD returns it; element operations on it get the
// kernel's EINVAL. A failed prepare or load and BpfObjectClose close every
// descriptor, placeholders included, and BpfMapFD returns -1 from then on,
// as it does for a nil map.
func BpfMapFD(m *BpfMap) int {
	if m == nil || !mapIsCreated(m) {
		return -1
	}
	return m.fd
}

// BpfMapAutocreate reports whether BpfObjectPrepare, or the prepare
// BpfObjectLoad runs, creates m. It is true after the open, except for the
// first map of a struct_ops section whose name starts with '?', and
// BpfMapSetAutocreate changes it. The prepare clears it for a per-CPU data
// map on a kernel without global per-CPU data. A nil map reports false.
func BpfMapAutocreate(m *BpfMap) bool {
	if m == nil {
		return false
	}
	return m.autocreate
}

// BpfMapSetAutocreate sets whether BpfObjectPrepare, or the prepare
// BpfObjectLoad runs, creates m. A map the prepare does not create keeps
// its placeholder descriptor, is not pinned, and each program reference to
// it is replaced with calls the verifier rejects only when they are
// reachable, so a program that uses the map fails the load.
// A struct_ops map that is not created does not load the programs only it
// refers to.
//
// It fails with EBUSY once the map counts as created: after BpfMapReuseFD,
// and once BpfObjectPrepare or BpfObjectLoad has run, even when it failed.
// It fails with EINVAL for a nil map and for a map of a closed object.
func BpfMapSetAutocreate(m *BpfMap, autocreate bool) error {
	const op = "bpf_map__set_autocreate"

	if m == nil || (m.obj != nil && m.obj.closed) {
		return &Error{Op: op, Errno: unix.EINVAL}
	}
	if mapIsCreated(m) {
		return &Error{Op: op, Errno: unix.EBUSY}
	}
	m.autocreate = autocreate
	return nil
}

// BpfMapAutoattach reports whether the map is marked to be registered by an
// attach of the whole object. The open marks every struct_ops map of a
// .struct_ops or .struct_ops.link section, those of a section whose name
// starts with '?' included, even the first one, which the load does not
// create, and no other map; BpfMapSetAutoattach changes the mark. Nothing in this package reads
// it: in libbpf only the skeleton's attach registers the maps it marks,
// and the port has no skeleton. BpfMapAttachStructOps registers a map
// whatever its mark. A nil map reports false.
func BpfMapAutoattach(m *BpfMap) bool {
	if m == nil {
		return false
	}
	return m.autoattach
}

// BpfMapSetAutoattach marks or unmarks a struct_ops map for registration by
// an attach of the whole object, as BpfMapAutoattach describes; nothing in
// this package reads the mark. It works in every state of the object,
// after BpfObjectPrepare and BpfObjectLoad too.
//
// It fails with EINVAL for a map that is not a struct_ops map, a nil map
// and a map of a closed object.
func BpfMapSetAutoattach(m *BpfMap, autoattach bool) error {
	const op = "bpf_map__set_autoattach"

	if m == nil || (m.obj != nil && m.obj.closed) || !bpfMapIsStructOps(m) {
		return &Error{Op: op, Errno: unix.EINVAL}
	}
	m.autoattach = autoattach
	return nil
}

// BpfMapPinPath returns the pin path set on the map, or an empty string.
// After the open it is the path a LIBBPF_PIN_BY_NAME definition gives the
// map under BpfObjectOpenOpts.PinRootPath, and empty for any other map;
// BpfMapSetPinPath and BpfMapPin change it.
func BpfMapPinPath(m *BpfMap) string {
	if m == nil {
		return ""
	}
	return m.pinPath
}

// BpfMapLookupElem reads the value for key from a loaded map and copies it
// into value.
//
// This call and the four next to it, BpfMapUpdateElem, BpfMapDeleteElem,
// BpfMapLookupAndDeleteElem and BpfMapGetNextKey, may run concurrently with
// each other once the map is loaded: each builds its own attribute of the
// call and reads the map's descriptor and sizes. No other call on the object
// may run while one of them does.
//
// key must match the map key size and value the size the kernel copies out,
// or the call fails with EINVAL before the kernel could write past the end
// of value. For most maps that is the map value size. A per-CPU map
// (BPF_MAP_TYPE_PERCPU_ARRAY, BPF_MAP_TYPE_PERCPU_HASH,
// BPF_MAP_TYPE_LRU_PERCPU_HASH or BPF_MAP_TYPE_PERCPU_CGROUP_STORAGE) returns
// one value per possible CPU, each padded to a multiple of 8 bytes, so value
// must hold LibbpfNumPossibleCpus times the padded value size. With BPF_F_CPU
// or BPF_F_ALL_CPUS in flags it returns a single value of the map value size
// instead; setting both is EINVAL. flags is otherwise passed to the kernel
// unchanged. A map with key size 0, such as a queue or stack, takes an empty
// key.
//
// Before BpfObjectPrepare or BpfObjectLoad the call fails with ENOENT,
// unless BpfMapReuseFD gave the map a descriptor; a prepared map works
// before its programs are loaded. After a failed prepare or load, or
// BpfObjectClose, the map has no descriptor, and the call fails with EINVAL
// after the key size check. A map the prepare did not create, such as one
// BpfMapSetAutocreate turned off, keeps its placeholder descriptor, so
// the call reaches the kernel, which returns EINVAL for a descriptor that is
// not a BPF map. A failed lookup returns an *Error with the kernel errno, for
// example ENOENT when the key is absent, or EINVAL for BPF_F_CPU and
// BPF_F_ALL_CPUS on a kernel that does not have them.
func BpfMapLookupElem(m *BpfMap, key, value []byte, flags uint64) error {
	const op = "bpf_map__lookup_elem"

	if err := validateMapOp(op, m, len(key), len(value), true, flags); err != nil {
		return err
	}
	if err := sys.MapLookupElem(m.fd, key, value, flags); err != nil {
		return &Error{Op: op, Errno: errnoFromError(err)}
	}
	return nil
}

// BpfMapUpdateElem writes value for key into a loaded map.
//
// key and value follow the size rules of BpfMapLookupElem: a per-CPU map
// takes one 8-byte aligned value per possible CPU, or a single value with
// BPF_F_CPU or BPF_F_ALL_CPUS in flags. flags is BPF_ANY, BPF_NOEXIST or
// BPF_EXIST, possibly with other BPF_F_* bits, and is passed to the kernel
// unchanged. A queue or stack map takes an empty key and pushes value.
//
// The call fails with EINVAL for a buffer of the wrong size, and before the
// load or for a map without a descriptor as BpfMapLookupElem describes. A
// failed update returns an *Error with the kernel errno, for example EEXIST
// for BPF_NOEXIST on an existing key, E2BIG for a full hash map, or EPERM for
// a frozen map.
func BpfMapUpdateElem(m *BpfMap, key, value []byte, flags uint64) error {
	const op = "bpf_map__update_elem"

	if err := validateMapOp(op, m, len(key), len(value), true, flags); err != nil {
		return err
	}
	if err := sys.MapUpdateElem(m.fd, key, value, flags); err != nil {
		return &Error{Op: op, Errno: errnoFromError(err)}
	}
	return nil
}

// BpfMapDeleteElem removes key from a loaded map.
//
// key must match the map key size; no value is involved. flags is passed to
// the kernel unchanged. The call fails with EINVAL for a key of the wrong
// size, and before the load or for a map without a descriptor as
// BpfMapLookupElem describes. A failed delete returns an *Error with the
// kernel errno, for example ENOENT when the key is absent,
// or EINVAL for an array map, whose elements cannot be deleted.
func BpfMapDeleteElem(m *BpfMap, key []byte, flags uint64) error {
	const op = "bpf_map__delete_elem"

	if err := validateMapOp(op, m, len(key), 0, false, flags); err != nil {
		return err
	}
	if err := sys.MapDeleteElem(m.fd, key, flags); err != nil {
		return &Error{Op: op, Errno: errnoFromError(err)}
	}
	return nil
}

// BpfMapLookupAndDeleteElem copies the value for key into value and removes
// the element from a loaded map in one step.
//
// key and value follow the size rules of BpfMapLookupElem. A queue or stack
// map takes an empty key and pops its next element. flags is passed to the
// kernel unchanged. The call fails with EINVAL for a buffer of the wrong
// size, and before the load or for a map without a descriptor as
// BpfMapLookupElem describes. A failed call returns an *Error with the kernel
// errno, for example ENOENT when the key is absent; a kernel
// older than 5.14 supports the command only for queue and stack maps and
// returns ENOTSUPP (524) for the others.
func BpfMapLookupAndDeleteElem(m *BpfMap, key, value []byte, flags uint64) error {
	const op = "bpf_map__lookup_and_delete_elem"

	if err := validateMapOp(op, m, len(key), len(value), true, flags); err != nil {
		return err
	}
	if err := sys.MapLookupAndDeleteElem(m.fd, key, value, flags); err != nil {
		return &Error{Op: op, Errno: errnoFromError(err)}
	}
	return nil
}

// BpfMapGetNextKey copies the key that follows curKey in a loaded map into
// nextKey. An empty curKey asks for the first key, so a caller walks the map
// by starting with nil and passing each returned key back in.
//
// nextKey must match the map key size, and so must curKey when it is not
// empty. The call fails with EINVAL for a buffer of the wrong size, and
// before the load or for a map without a descriptor as BpfMapLookupElem
// describes. After the last key the kernel returns ENOENT.
func BpfMapGetNextKey(m *BpfMap, curKey, nextKey []byte) error {
	const op = "bpf_map__get_next_key"

	if err := validateMapOp(op, m, len(nextKey), 0, false, 0); err != nil {
		return err
	}
	if len(curKey) != 0 && len(curKey) != int(m.keySize) {
		return &Error{Op: op, Errno: unix.EINVAL, Log: fmt.Sprintf(
			"map '%s': unexpected current key size %d provided, expected %d", m.name, len(curKey), m.keySize)}
	}
	if err := sys.MapGetNextKey(m.fd, curKey, nextKey); err != nil {
		return &Error{Op: op, Errno: errnoFromError(err)}
	}
	return nil
}

// BpfMapInitialValue returns the initial value of an internal map: the
// section image of a .data, .rodata, .bss or per-CPU data map, or the
// extern values of the .kconfig map. It returns nil for a map defined in the
// .maps section, which has no initial value, other than the ARENA map, and
// for a nil map.
//
// Before the prepare, by BpfObjectPrepare or BpfObjectLoad, the slice
// aliases the object's buffer and is BpfMapValueSize bytes long: changing
// its bytes changes what the prepare writes into the map, as
// BpfMapSetInitialValue does. The prepare writes the resolved extern
// values into the .kconfig map's buffer.
//
// Once the prepare has created and populated the map, the call returns
// another slice, so a caller must fetch it again after the prepare. A map
// the prepare created with BPF_F_MMAPABLE, which an internal map gets when a
// variable in it is visible outside the object, is mapped into the process
// and the slice is the kernel map's own memory, which programs and user
// space share: writing to the slice of a .data or .bss map changes what
// programs read, and the slice shows what they write. The .rodata and
// .kconfig maps are mapped read-only, so writing to their slice faults,
// and the program crashes. A per-CPU data map, which the kernel cannot
// map, returns a read-only copy of the value the load wrote, and any other
// internal map, such as one whose variables are all static, returns nil.
// The slice ends at the value, so appending to it copies instead of
// writing into the mapping. The slice from before the load stays the
// object's buffer and no longer affects the map. A map BpfMapReuseFD gives
// another kernel map after the load keeps the mapping of the map the load
// created, cut to the smaller of its size and the new value size. A map the load skipped, or that BpfMapReuseFD gave a
// kernel map, keeps the object's buffer. A failed BpfObjectLoad keeps what
// the load had mapped by then, and the kernel map stays alive behind the
// mapping although its descriptor is closed. BpfObjectClose unmaps the
// memory and releases the buffer, and the call returns nil from then on;
// a slice it returned after the load must not be used after the close.
//
// For a struct_ops map it returns the local value: the variable's bytes,
// laid out as its struct in the object BTF. Changing a member before
// BpfObjectLoad changes what the load copies into the kernel value. A
// function pointer member holds the section's bytes, normally zero: the
// program it refers to is kept apart, so it cannot be replaced through the
// slice, and nonzero bytes there fail the load. The slice keeps the local
// struct's size after the load, when BpfMapValueSize reports the kernel
// value's.
//
// For the ARENA map it returns the global __arena variables, as many bytes
// as the object's .addr_space.1 section has. Before the prepare that is
// the object's copy of the section, which the load copies into the arena,
// or nil when the object has no such variables. Once the load has created
// and mapped the arena, it is the arena's live memory from its start, which
// programs and user space share: the variables themselves are there only on
// kernels where the load places them at the start of the arena; elsewhere
// they are at the arena's end, and the slice holds what the programs
// allocated at its start. The slice is empty, not nil, for an arena without
// variables. BpfObjectClose unmaps the arena, so the slice must not be used
// after it.
func BpfMapInitialValue(m *BpfMap) []byte {
	if m == nil {
		return nil
	}
	if bpfMapIsStructOps(m) && m.stOps != nil {
		return m.stOps.data
	}
	if m.mmaped != nil {
		n := min(initialValueSize(m), len(m.mmaped))
		return m.mmaped[:n:n]
	}
	if m.noInitialValue {
		return nil
	}
	return m.initialValue
}

// initialValueSize is the size BpfMapSetInitialValue takes for m: the size
// of the object's global __arena variables for an ARENA map, the value size
// for any other map.
func initialValueSize(m *BpfMap) int {
	if m.mapType == BPF_MAP_TYPE_ARENA && m.obj != nil {
		return m.obj.arenaDataSz
	}
	return int(m.valueSize)
}

// BpfMapSetInitialValue replaces the initial value of an internal map with a
// copy of data, so BpfObjectLoad writes data into the map instead of the
// section image. A per-CPU data map starts with data on every possible CPU.
// For the ARENA map it replaces the global __arena variables the load
// copies into the arena.
//
// data must be exactly the map value size, or for the ARENA map the size
// of the object's .addr_space.1 section. The call fails with EBUSY once
// the map counts as created: after BpfMapReuseFD, and once BpfObjectPrepare
// or BpfObjectLoad has run on the object, even when it failed or did not
// create this map, whatever the map's protection: after the prepare a
// writable data map is changed through the slice BpfMapInitialValue
// returns. It fails with
// EINVAL for a nil map, a map without an initial value, such as one
// defined in the .maps section other than an ARENA map with global
// __arena variables, or a struct_ops map, whose local value
// BpfMapInitialValue changes in place, the .kconfig map, whose values the
// load resolves, or data of another size. A .rodata map can be set before
// the load like any data map. After BpfObjectClose, which released the
// initial value, it fails with EINVAL whatever the map's state was.
func BpfMapSetInitialValue(m *BpfMap, data []byte) error {
	const op = "bpf_map__set_initial_value"

	if m == nil || (m.obj != nil && m.obj.closed) {
		return &Error{Op: op, Errno: unix.EINVAL}
	}
	if mapIsCreated(m) {
		return &Error{Op: op, Errno: unix.EBUSY}
	}
	if m.initialValue == nil || m.libbpfType == libbpfMapKconfig {
		return &Error{Op: op, Errno: unix.EINVAL}
	}
	if want := initialValueSize(m); len(data) != want {
		return &Error{Op: op, Errno: unix.EINVAL, Log: fmt.Sprintf(
			"map '%s': initial value size %d, expected %d", m.name, len(data), want)}
	}

	copy(m.initialValue, data)
	return nil
}

// mapIsCreated reports whether m is past the point where its definition can
// change: the caller gave it a kernel map with BpfMapReuseFD, or a prepare
// of its object has run, through BpfObjectPrepare or BpfObjectLoad,
// successfully or not. A created map may still have no kernel map: the
// prepare skipped it, which keeps the placeholder, or failed, which closed
// the descriptor.
func mapIsCreated(m *BpfMap) bool {
	return m.reused || (m.obj != nil && m.obj.state >= objPrepared)
}

// validateMapOp checks an element operation op on m with keySize and
// valueSize byte buffers and flags. A nil map is EINVAL, and a map that is
// not created yet is ENOENT. A key of another size than the map's is EINVAL,
// and so is a created map without a descriptor, after a failed load or
// BpfObjectClose; a map the load skipped has its placeholder and passes.
// When checkValueSize is set, the value size is checked too: a per-CPU map takes
// one value per possible CPU at an 8-byte aligned stride, unless flags
// selects one CPU or all CPUs, which take a single value; BPF_F_CPU and
// BPF_F_ALL_CPUS together are rejected. Every other map takes exactly its
// value size. A failed check is EINVAL with the reason in the log.
func validateMapOp(op string, m *BpfMap, keySize, valueSize int, checkValueSize bool, flags uint64) error {
	if m == nil {
		return &Error{Op: op, Errno: unix.EINVAL}
	}
	if !mapIsCreated(m) {
		return &Error{Op: op, Errno: unix.ENOENT}
	}

	invalid := func(format string, args ...any) error {
		return &Error{Op: op, Errno: unix.EINVAL, Log: fmt.Sprintf(format, args...)}
	}
	if keySize != int(m.keySize) {
		return invalid("map '%s': unexpected key size %d provided, expected %d", m.name, keySize, m.keySize)
	}
	if m.fd < 0 {
		return invalid("map '%s': can't use BPF map without FD (was it created?)", m.name)
	}
	if !checkValueSize {
		return nil
	}

	if !isPercpuMapType(m.mapType) {
		if valueSize != int(m.valueSize) {
			return invalid("map '%s': unexpected value size %d provided, expected %d", m.name, valueSize, m.valueSize)
		}
		return nil
	}

	if flags&(BPF_F_CPU|BPF_F_ALL_CPUS) != 0 {
		if flags&BPF_F_CPU != 0 && flags&BPF_F_ALL_CPUS != 0 {
			return invalid("map '%s': BPF_F_CPU and BPF_F_ALL_CPUS are mutually exclusive", m.name)
		}
		if valueSize != int(m.valueSize) {
			return invalid("map '%s': unexpected value size %d provided for either BPF_F_CPU or BPF_F_ALL_CPUS, expected %d",
				m.name, valueSize, m.valueSize)
		}
		return nil
	}

	numCPU := libbpfNumPossibleCPUs()
	if want := percpuValueSize(m.valueSize, numCPU); numCPU < 0 || valueSize != want {
		return invalid("map '%s': unexpected value size %d provided for per-CPU map, expected %d * %d = %d",
			m.name, valueSize, numCPU, roundup(int(m.valueSize), 8), want)
	}
	return nil
}

// isPercpuMapType reports whether a map of type t keeps one value per
// possible CPU in each element.
func isPercpuMapType(t BpfMapType) bool {
	switch t {
	case BPF_MAP_TYPE_PERCPU_ARRAY,
		BPF_MAP_TYPE_PERCPU_HASH,
		BPF_MAP_TYPE_LRU_PERCPU_HASH,
		BPF_MAP_TYPE_PERCPU_CGROUP_STORAGE:
		return true
	}
	return false
}

// percpuValueSize returns the size of the element value of a per-CPU map with
// value size valueSize on numCPU possible CPUs: the kernel copies each CPU's
// value at a stride rounded up to 8 bytes.
func percpuValueSize(valueSize uint32, numCPU int) int {
	return numCPU * roundup(int(valueSize), 8)
}
