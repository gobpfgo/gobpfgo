// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/btf_dump.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: btf_dump__new, btf_dump__free, btf_dump__dump_type, btf_dump_resize, btf_dump_mark_referenced, btf_dump_order_type, btf_dump_emit_type

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"fmt"
	"sort"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	"golang.org/x/sys/unix"
)

// BtfDumpPrintFunc receives one formatted chunk of the dump. It mirrors the C
// printf callback: the dumper owns the format string and the caller formats
// the arguments.
type BtfDumpPrintFunc func(format string, args ...any)

// BtfDumpOpts are the options of BtfDumpNew. The C library has only a size
// field; the Go API takes the struct as is.
type BtfDumpOpts struct{}

// dumpOrderState is the topological sort state of a type.
type dumpOrderState uint8

const (
	dumpOrderNone dumpOrderState = iota
	dumpOrdering
	dumpOrdered
)

// dumpEmitState is the definition emission state of a type.
type dumpEmitState uint8

const (
	dumpEmitNone dumpEmitState = iota
	dumpEmitting
	dumpEmitted
)

// dumpTypeState is the per-type state from the C library's
// btf_dump_type_aux_state.
type dumpTypeState struct {
	order        dumpOrderState
	emit         dumpEmitState
	fwdEmitted   bool
	nameResolved bool
	referenced   bool
}

// dumpDeclTag is one BTF_KIND_DECL_TAG sorted by target and tag id.
type dumpDeclTag struct {
	targetID uint32
	tagID    uint32
}

// BtfDump emits C declarations from a BTF type table. It caches which types
// were already emitted, so a caller can dump selected types and get only the
// dependencies that are still missing.
type BtfDump struct {
	btf    *btf.Spec
	printf BtfDumpPrintFunc
	// ptrSz is the BTF's pointer size when the dumper was made, or the
	// host's when it has none.
	ptrSz int

	stripMods    bool
	skipAnonDefs bool
	lastID       int
	freed        bool

	states   []dumpTypeState
	declTags []dumpDeclTag
	// cachedNames holds, by type ID, the names that resolveName gave a
	// ___N suffix. Most types keep their own name, so a map is far
	// smaller than one entry per type of a kernel BTF.
	cachedNames map[uint32]string

	emitQueue []uint32
	declStack []uint32

	typeNames  map[string]int
	identNames map[string]int

	// typed is the state of the BtfDumpDumpTypeData call in progress.
	typed *dumpData
}

// BtfDumpNew creates a dumper for b.
func BtfDumpNew(b *Btf, printf BtfDumpPrintFunc, opts *BtfDumpOpts) (*BtfDump, error) {
	spec, err := b.btfSpec()
	if err != nil {
		return nil, err
	}
	if printf == nil {
		return nil, &Error{Op: "btf_dump__new", Errno: unix.EINVAL}
	}

	return &BtfDump{
		btf:         spec,
		printf:      printf,
		ptrSz:       spec.PointerSizeOrHost(),
		cachedNames: make(map[uint32]string),
		typeNames:   make(map[string]int),
		identNames:  make(map[string]int),
	}, nil
}

// BtfDumpFree releases the dumper. It is nil-safe and idempotent.
func BtfDumpFree(d *BtfDump) {
	if d == nil {
		return
	}
	d.freed = true
	d.btf = nil
	d.states = nil
	d.cachedNames = nil
	d.declTags = nil
	d.emitQueue = nil
	d.declStack = nil
	d.typeNames = nil
	d.identNames = nil
}

// BtfDumpDumpType emits the C definition of id and every dependent type that
// has not been emitted yet.
func BtfDumpDumpType(d *BtfDump, id uint32) error {
	if d == nil || d.freed || d.btf == nil || id >= d.btf.TypeCnt() {
		return &Error{Op: "btf_dump__dump_type", Errno: unix.EINVAL}
	}
	if err := d.resize(); err != nil {
		return &Error{Op: "btf_dump__dump_type", Errno: errnoFromError(err), Log: err.Error()}
	}

	d.emitQueue = d.emitQueue[:0]
	if _, err := d.orderType(id, false); err != nil {
		return &Error{Op: "btf_dump__dump_type", Errno: unix.ELOOP, Log: err.Error()}
	}
	for _, queued := range d.emitQueue {
		d.emitType(queued, 0)
	}
	return nil
}

// resize grows the per-type state to cover the whole table and collects the
// declaration tags once. It reads the types' kinds and references without
// decoding them.
func (d *BtfDump) resize() error {
	lastID := int(d.btf.TypeCnt()) - 1
	if lastID <= d.lastID {
		return nil
	}

	if len(d.states) < lastID+1 {
		states := make([]dumpTypeState, lastID+1)
		copy(states, d.states)
		d.states = states
	}
	if d.lastID == 0 && len(d.states) > 0 {
		d.states[0].order = dumpOrdered
		d.states[0].emit = dumpEmitted
	}

	tagCount := len(d.declTags)
	err := d.btf.WalkRefs(uint32(d.lastID+1), func(id uint32, kind btf.Kind, refs []uint32) error {
		if err := d.markReferenced(id, kind, refs); err != nil {
			return err
		}
		if kind == btf.KindDeclTag {
			d.declTags = append(d.declTags, dumpDeclTag{targetID: refs[0], tagID: id})
		}
		return nil
	})
	if err != nil {
		d.declTags = d.declTags[:tagCount]
		return err
	}
	if len(d.declTags) != tagCount {
		sort.Slice(d.declTags, func(i, j int) bool {
			if d.declTags[i].targetID != d.declTags[j].targetID {
				return d.declTags[i].targetID < d.declTags[j].targetID
			}
			return d.declTags[i].tagID < d.declTags[j].tagID
		})
	}

	d.lastID = lastID
	return nil
}

// markReferenced marks the types refs that type id, of kind, refers to, so
// a top-level anonymous enum can be distinguished from one embedded in a
// struct field. refs are in the order btf.Type.VisitTypeIDs gives them, and
// the kinds without references give none.
//
// A function prototype marks its parameter types but not its return type,
// so an anonymous enum that only a prototype returns is also emitted as a
// top-level definition. The return type is still checked against the
// table, as the dumper follows it later.
//
// It tests the few kinds whose references are not marked instead of
// switching over every kind, and leaves a reference past the table to
// markPastTable: one record's kind does not predict the next one's, and on
// a kernel BTF a switch over every kind cost more than the marking.
func (d *BtfDump) markReferenced(id uint32, kind btf.Kind, refs []uint32) error {
	switch {
	case kind == btf.KindVoid || kind > btf.KindMax:
		return fmt.Errorf("btf: dump: unsupported kind %v", kind)
	case kind == btf.KindFwd || kind == btf.KindLocProto || kind == btf.KindLocSec:
		// A forward declaration refers to no type, and the C library
		// does not mark what the LOC kinds refer to.
		return nil
	case kind == btf.KindFuncProto:
		if int(refs[0]) >= len(d.states) {
			return d.markPastTable(id, kind, refs)
		}
		refs = refs[1:]
	}

	states := d.states
	for i, ref := range refs {
		if int(ref) >= len(states) {
			return d.markPastTable(id, kind, refs[i:])
		}
		states[ref].referenced = true
	}
	return nil
}

// markPastTable marks the rest of refs, the types that type id refers to,
// the first of which is past the type table, and fails with EINVAL, the
// errno with which the C library refuses such a BTF when it is created, so
// the dumper never follows it. With several references past the table the
// last one marked is reported; the C library marks an array's index type
// before its element type, so for an array that is the element type, first
// in refs.
func (d *BtfDump) markPastTable(id uint32, kind btf.Kind, refs []uint32) error {
	bad := refs[0]
	for _, ref := range refs[1:] {
		switch {
		case int(ref) < len(d.states):
			d.states[ref].referenced = true
		case kind != btf.KindArray:
			bad = ref
		}
	}
	return &Error{Op: "btf_dump", Errno: unix.EINVAL, Log: fmt.Sprintf("type [%d] refers to type [%d] past the table", id, bad)}
}

// addEmitQueue appends a type to the emission queue.
func (d *BtfDump) addEmitQueue(id uint32) {
	d.emitQueue = append(d.emitQueue, id)
}

// orderType topologically orders the definitions id depends on. It returns
// true for a strong link, false when a forward declaration is enough, and an
// error for an unsatisfiable cycle.
func (d *BtfDump) orderType(id uint32, throughPtr bool) (bool, error) {
	state := &d.states[id]
	if state.order == dumpOrdered {
		return true, nil
	}

	t := d.btf.Type(id)
	if state.order == dumpOrdering {
		if isComposite(t) && throughPtr && t.NameOff != 0 {
			return false, nil
		}
		return false, fmt.Errorf("unsatisfiable type cycle, id:[%d]", id)
	}

	switch t.Kind {
	case btf.KindInt, btf.KindFloat:
		state.order = dumpOrdered
		return false, nil
	case btf.KindPtr:
		strong, err := d.orderType(t.SizeOrType, true)
		state.order = dumpOrdered
		return strong, err
	case btf.KindArray:
		if t.Array == nil {
			return false, fmt.Errorf("btf: dump: type %d has no array payload", id)
		}
		return d.orderType(t.Array.Type, false)
	case btf.KindStruct, btf.KindUnion:
		if throughPtr && t.NameOff != 0 {
			return false, nil
		}
		state.order = dumpOrdering
		for _, member := range t.Members {
			if _, err := d.orderType(member.Type, false); err != nil {
				return false, err
			}
		}
		if t.NameOff != 0 {
			d.addEmitQueue(id)
		}
		state.order = dumpOrdered
		return true, nil
	case btf.KindEnum, btf.KindEnum64, btf.KindFwd:
		if t.NameOff != 0 || !state.referenced {
			d.addEmitQueue(id)
		}
		state.order = dumpOrdered
		return true, nil
	case btf.KindTypedef:
		strong, err := d.orderType(t.SizeOrType, throughPtr)
		if err != nil {
			return false, err
		}
		if throughPtr && !strong {
			return false, nil
		}
		d.addEmitQueue(id)
		state.order = dumpOrdered
		return true, nil
	case btf.KindVolatile, btf.KindConst, btf.KindRestrict, btf.KindTypeTag:
		return d.orderType(t.SizeOrType, throughPtr)
	case btf.KindFuncProto:
		strong, err := d.orderType(t.SizeOrType, throughPtr)
		if err != nil {
			return false, err
		}
		for _, param := range t.Params {
			paramStrong, err := d.orderType(param.Type, throughPtr)
			if err != nil {
				return false, err
			}
			strong = strong || paramStrong
		}
		return strong, nil
	case btf.KindFunc, btf.KindVar, btf.KindDatasec, btf.KindDeclTag,
		btf.KindLocParam, btf.KindLocProto, btf.KindLocSec:
		state.order = dumpOrdered
		return false, nil
	default:
		return false, fmt.Errorf("btf: dump: unsupported kind %v", t.Kind)
	}
}

// emitType emits the definition of id when the kind has one, and the forward
// declarations its members need. contID is the containing struct or union.
func (d *BtfDump) emitType(id, contID uint32) {
	state := &d.states[id]
	if state.emit == dumpEmitted {
		return
	}

	t := d.btf.Type(id)
	topLevel := contID == 0

	if state.emit == dumpEmitting {
		if state.fwdEmitted {
			return
		}
		switch t.Kind {
		case btf.KindStruct, btf.KindUnion:
			if id == contID {
				return
			}
			if t.NameOff == 0 {
				prWarn("anonymous struct/union loop, id:[%d]\n", id)
				return
			}
			d.emitStructFwd(id, t)
			d.print(";\n\n")
			state.fwdEmitted = true
		case btf.KindTypedef:
			if !d.blacklisted(id) {
				d.emitTypedefDef(id, t, 0)
				d.print(";\n\n")
			}
			state.fwdEmitted = true
		}
		return
	}

	switch t.Kind {
	case btf.KindInt:
		d.emitMissingAliases(id, t)
		state.emit = dumpEmitted
	case btf.KindEnum, btf.KindEnum64:
		if topLevel {
			d.emitEnumDef(id, t, 0)
			d.print(";\n\n")
		}
		state.emit = dumpEmitted
	case btf.KindPtr, btf.KindVolatile, btf.KindConst, btf.KindRestrict, btf.KindTypeTag:
		d.emitType(t.SizeOrType, contID)
	case btf.KindArray:
		if t.Array != nil {
			d.emitType(t.Array.Type, contID)
		}
	case btf.KindFwd:
		d.emitFwdDef(id, t)
		d.print(";\n\n")
		state.emit = dumpEmitted
	case btf.KindTypedef:
		state.emit = dumpEmitting
		d.emitType(t.SizeOrType, id)
		if !state.fwdEmitted && !d.blacklisted(id) {
			d.emitTypedefDef(id, t, 0)
			d.print(";\n\n")
		}
		state.emit = dumpEmitted
	case btf.KindStruct, btf.KindUnion:
		state.emit = dumpEmitting
		if topLevel || t.NameOff == 0 {
			newContID := contID
			if t.NameOff != 0 {
				newContID = id
			}
			for _, member := range t.Members {
				d.emitType(member.Type, newContID)
			}
		} else if !state.fwdEmitted && id != contID {
			d.emitStructFwd(id, t)
			d.print(";\n\n")
			state.fwdEmitted = true
		}
		if topLevel {
			d.emitStructDef(id, t, 0)
			d.print(";\n\n")
			state.emit = dumpEmitted
		} else {
			state.emit = dumpEmitNone
		}
	case btf.KindFuncProto:
		d.emitType(t.SizeOrType, contID)
		for _, param := range t.Params {
			d.emitType(param.Type, contID)
		}
	}
}

func (d *BtfDump) print(format string, args ...any) {
	d.printf(format, args...)
}

func (d *BtfDump) blacklisted(id uint32) bool {
	t := d.btf.Type(id)
	return t.NameOff != 0 && t.Name == "__builtin_va_list"
}

func isComposite(t *btf.Type) bool {
	return t.Kind == btf.KindStruct || t.Kind == btf.KindUnion
}

func isMod(t *btf.Type) bool {
	return t.Kind == btf.KindVolatile || t.Kind == btf.KindConst ||
		t.Kind == btf.KindRestrict || t.Kind == btf.KindTypeTag
}

func isArray(t *btf.Type) bool { return t.Kind == btf.KindArray }
func isEnum(t *btf.Type) bool  { return t.Kind == btf.KindEnum }

// missingBaseTypes aliases GCC internal vector types to standard C types.
var missingBaseTypes = [][2]string{
	{"__Poly8_t", "unsigned char"},
	{"__Poly16_t", "unsigned short"},
	{"__Poly64_t", "unsigned long long"},
	{"__Poly128_t", "unsigned __int128"},
}

func (d *BtfDump) emitMissingAliases(id uint32, t *btf.Type) {
	name := d.typeName(id)
	for _, alias := range missingBaseTypes {
		if name == alias[0] {
			d.print("typedef %s %s;\n\n", alias[1], name)
			return
		}
	}
}
