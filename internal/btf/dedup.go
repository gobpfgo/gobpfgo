// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/btf.c
// libbpf-source: src/hashmap.c
// libbpf-source: src/hashmap.h
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: btf__dedup, btf_dedup_new, btf_dedup_free, btf_dedup_table_add, btf_dedup_hypot_map_add, btf_dedup_clear_hypot_map, btf_for_each_str_off, strs_dedup_remap_str_off, btf_dedup_strings, btf_dedup_compact_types, btf_dedup_remap_type_id, btf_dedup_remap_types, hashmap__append, hashmap_add_entry, hashmap_needs_to_grow, hashmap_grow, hashmap__for_each_key_entry, hash_bits

package btf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"syscall"
)

// Values of the canonical and hypothetical maps. An entry at most
// maxNrTypes is a type ID; the others mark a type that has no mapping yet or
// whose reference chain is being resolved.
const (
	maxNrTypes    = 0x7fffffff
	unprocessedID = ^uint32(0)
	inProgressID  = ^uint32(0) - 1
)

// DedupOpts are the options of Dedup.
type DedupOpts struct {
	// Ext is the .BTF.ext section that goes with the spec, or nil, in
	// either byte order, which its magic gives, as libbpf's btf_ext__new
	// reads it. Dedup keeps the strings it references and rewrites its
	// type IDs and string offsets in place, in that byte order.
	Ext []byte
}

// dedup is the state of one Dedup call. canon maps each type ID to its
// canonical type ID, or to unprocessedID; a canonical type maps to itself,
// and a resolved forward declaration to the struct or union it names. hypot
// is the hypothetical map of one struct equivalence check, from a type of the
// canonical graph to the type of the candidate graph, and hypotList lists
// the IDs it maps; after compaction hypot maps each canonical type ID to its
// final ID.
type dedup struct {
	spec      *Spec
	ext       []byte
	table     dedupTable
	canon     []uint32
	hypot     []uint32
	hypotList []uint32
}

// Dedup removes duplicate types from the spec and returns the type ID map:
// remap[id] is the new ID of the type that had ID id.
//
// Types that describe the same C type are merged into the first of them,
// including struct and union graphs with cycles. A struct or union forward
// declaration is resolved to the struct or union of that name when a type
// graph comparison links them or the name is unambiguous, and an enum
// forward declaration to the full enum. VAR and DATASEC types are never
// merged, nor are LOCSEC types; LOC_PARAM types are merged like INTs, and
// LOC_PROTO types like reference types. The kept types stay in their
// original order, and every type ID in the spec and in opts.Ext is
// rewritten.
//
// The string table is rebuilt from the strings the types and opts.Ext
// reference, in the order they are referenced, unless the strings are
// already unique, as in a spec from NewSpec, which keeps its table.
//
// On success Raw returns the new blob, and the Set and Fixup methods work on
// the new type IDs. On error the types, the strings and opts.Ext may be
// partly rewritten and must be discarded. The error wraps EINVAL for a type
// that cannot be deduplicated, among them a type of a kind past KindMax,
// whose raw payload's type IDs and string offsets are unknown and which
// libbpf's btf__dedup refuses with EINVAL, ELOOP for a reference cycle that
// does not go
// through a struct, union or typedef, and EOPNOTSUPP for a BTF header with
// unknown fields and for a spec from MergeSplit or ParseSplit; split BTF is
// not deduplicated against its base. A kind layout section is kept as it
// is, after the types.
func (s *Spec) Dedup(opts *DedupOpts) ([]uint32, error) {
	d := newDedup(s, opts)
	if err := s.checkDedup(d.ext); err != nil {
		return nil, fmt.Errorf("btf: dedup: %w", err)
	}
	d.setInfoWords()

	steps := []struct {
		name string
		run  func() error
	}{
		{"strings", d.dedupStrings},
		{"primitive types", d.dedupPrimTypes},
		{"struct types", d.dedupStructTypes},
		{"forward declarations", d.resolveFwds},
		{"reference types", d.dedupRefTypes},
		{"compaction", d.compactTypes},
		{"type remap", d.remapTypes},
	}
	for _, step := range steps {
		if err := step.run(); err != nil {
			return nil, fmt.Errorf("btf: dedup %s: %w", step.name, err)
		}
	}

	remap := make([]uint32, len(d.canon))
	for id := range remap {
		remap[id] = d.hypot[d.resolveTypeID(uint32(id))]
	}
	if err := s.encode(); err != nil {
		return nil, err
	}
	return remap, nil
}

// checkDedup rejects what Dedup cannot handle before it changes anything: a
// spec merged from split BTF, a byte order that cannot encode, a header with
// nonzero bytes past its known fields, which libbpf does not modify, a type
// of a kind past KindMax, a type without its kind's payload, a type ID out
// of range in the types or in ext, and a malformed ext.
func (s *Spec) checkDedup(ext []byte) error {
	if s.mergedSplit {
		return fmt.Errorf("%w: split BTF merged with its base", syscall.EOPNOTSUPP)
	}
	if _, ok := s.ByteOrder.(binary.AppendByteOrder); !ok {
		return fmt.Errorf("%w: byte order %v cannot encode", syscall.EINVAL, s.ByteOrder)
	}
	if len(s.types) == 0 || s.cached(0).Kind != KindVoid {
		return fmt.Errorf("%w: type 0 is not void", syscall.EINVAL)
	}

	if hdrLen := int(s.Header.HdrLen); hdrLen > builtHdrLen && len(s.raw) >= hdrLen {
		if slices.ContainsFunc(s.raw[builtHdrLen:hdrLen], func(b byte) bool { return b != 0 }) {
			return fmt.Errorf("%w: unknown BTF header fields", syscall.EOPNOTSUPP)
		}
	}

	n := uint32(len(s.types))
	for id := 1; id < len(s.types); id++ {
		t := s.cached(id)
		if t.Kind > KindMax {
			// libbpf's btf_field_iter_init refuses the kind when the
			// dedup walks the string offsets.
			return fmt.Errorf("%w: type %d has kind %d, past BTF_KIND_MAX", syscall.EINVAL, id, t.Kind)
		}
		if missingPayload(t) {
			return fmt.Errorf("%w: type %d has no %v payload", syscall.EINVAL, id, t.Kind)
		}
		err := t.VisitTypeIDs(func(ref *uint32) error {
			if *ref >= n {
				return fmt.Errorf("%w: type %d refers to type %d out of range", syscall.EINVAL, id, *ref)
			}
			return nil
		})
		if err != nil {
			return err
		}
	}

	if ext == nil {
		return nil
	}
	err := visitExtTypeIDs(ext, func(ref *uint32) error {
		if *ref >= n {
			return fmt.Errorf("%w: .BTF.ext refers to type %d out of range", syscall.EINVAL, *ref)
		}
		return nil
	})
	if err != nil {
		return withErrno(err)
	}
	return nil
}

// missingPayload reports whether t lacks the payload of its kind.
func missingPayload(t *Type) bool {
	switch t.Kind {
	case KindInt:
		return t.Int == nil
	case KindArray:
		return t.Array == nil
	case KindVar:
		return t.Var == nil
	case KindDeclTag:
		return t.DeclTag == nil
	case KindLocParam:
		return t.LocParam == nil
	}
	return false
}

// newDedup decodes every type of s and sets up the maps: void is canonical,
// VAR, DATASEC and LOCSEC types are canonical for themselves, and every
// other type is unprocessed.
func newDedup(s *Spec, opts *DedupOpts) *dedup {
	s.loadAll()
	d := &dedup{
		spec:  s,
		table: newDedupTable(len(s.types)),
		canon: make([]uint32, len(s.types)),
		hypot: make([]uint32, len(s.types)),
	}
	if opts != nil {
		d.ext = opts.Ext
	}
	for id := 1; id < len(s.types); id++ {
		switch s.cached(id).Kind {
		case KindVar, KindDatasec, KindLocSec:
			d.canon[id] = uint32(id)
		default:
			d.canon[id] = unprocessedID
		}
	}
	for id := range d.hypot {
		d.hypot[id] = unprocessedID
	}
	return d
}

// setInfoWords sets each type's Info to the info word of its kind, kind
// flag and vlen, which the hash and equality checks read, as libbpf's read
// the info word of a record: a type changed through its *Type since it was
// decoded or encoded may hold a stale one. No pass changes what the word
// encodes, and the encode that ends Dedup writes the same word.
func (d *dedup) setInfoWords() {
	for id := range d.spec.types {
		t := d.typ(uint32(id))
		t.Info = infoWord(t)
	}
}

// typ returns the type with id, which the caller has checked.
func (d *dedup) typ(id uint32) *Type {
	return d.spec.cached(int(id))
}

// isTypeMapped reports whether id already has a canonical type, possibly
// itself.
func (d *dedup) isTypeMapped(id uint32) bool {
	return d.canon[id] <= maxNrTypes
}

// resolveTypeID follows the canonical map from id to its canonical type ID,
// through a resolved forward declaration if needed. A type without a mapping
// resolves to itself.
func (d *dedup) resolveTypeID(id uint32) uint32 {
	for d.isTypeMapped(id) && d.canon[id] != id {
		id = d.canon[id]
	}
	return id
}

// resolveFwdID returns the struct or union a forward declaration id resolves
// to, or id when it is not a forward declaration or is unresolved.
func (d *dedup) resolveFwdID(id uint32) uint32 {
	if d.typ(id).Kind != KindFwd {
		return id
	}
	resolved := d.resolveTypeID(id)
	if d.typ(resolved).Kind != KindFwd {
		return resolved
	}
	return id
}

func (d *dedup) hypotMapAdd(from, to uint32) {
	d.hypotList = append(d.hypotList, from)
	d.hypot[from] = to
}

func (d *dedup) clearHypotMap() {
	for _, id := range d.hypotList {
		d.hypot[id] = unprocessedID
	}
	d.hypotList = d.hypotList[:0]
}

// dedupTable holds the canonical candidates of each type signature hash,
// laid out as libbpf's hashmap with the identity hash: 2^bits buckets, each
// a chain of entries, and every entry in one slice with the index of the
// next entry of its bucket. Iteration order matters, because the first
// matching candidate wins: a new entry goes to the head of its bucket, and
// when the table grows, the entries of each bucket move, head first, to
// the head of their new bucket, which reverses each hash's candidates. The
// table grows from empty to 4 buckets, then doubles whenever one more entry
// would fill more than three quarters of them.
type dedupTable struct {
	buckets []int32
	entries []dedupEntry
	bits    uint
}

// dedupEntry is one candidate of a dedupTable: its hash, its type ID and
// the index of the next entry of its bucket, or noEntry.
type dedupEntry struct {
	hash uint64
	id   uint32
	next int32
}

// noEntry ends a bucket's chain of entries.
const noEntry = -1

// newDedupTable returns an empty table with room for n entries, so that
// adding a candidate for each of n types does not grow the entry slice.
func newDedupTable(n int) dedupTable {
	return dedupTable{entries: make([]dedupEntry, 0, n)}
}

// hashBits returns the bucket of hash h in a table of 2^bits buckets: the
// top bits of h times the 64-bit golden ratio constant, and 0 for bits 0,
// as a Go shift by 64 gives.
func hashBits(h uint64, bits uint) uint64 {
	return (h * 11400714819323198485) >> (64 - bits)
}

// candidates returns the canonical candidates for hash h in iteration
// order, for a range loop. The loop must not add to the table.
func (tb *dedupTable) candidates(h uint64) func(yield func(id uint32) bool) {
	return func(yield func(id uint32) bool) {
		if len(tb.buckets) == 0 {
			return
		}
		for i := tb.buckets[hashBits(h, tb.bits)]; i != noEntry; i = tb.entries[i].next {
			if e := &tb.entries[i]; e.hash == h && !yield(e.id) {
				return
			}
		}
	}
}

// add makes id a canonical candidate for hash h.
func (tb *dedupTable) add(h uint64, id uint32) {
	if len(tb.buckets) == 0 || (len(tb.entries)+1)*4/3 > len(tb.buckets) {
		tb.grow()
	}
	b := hashBits(h, tb.bits)
	tb.entries = append(tb.entries, dedupEntry{hash: h, id: id, next: tb.buckets[b]})
	tb.buckets[b] = int32(len(tb.entries) - 1)
}

func (tb *dedupTable) grow() {
	bits := max(tb.bits+1, 2)
	buckets := make([]int32, 1<<bits)
	for i := range buckets {
		buckets[i] = noEntry
	}
	for _, head := range tb.buckets {
		for i := head; i != noEntry; {
			e := &tb.entries[i]
			next := e.next
			b := hashBits(e.hash, bits)
			e.next = buckets[b]
			buckets[b] = i
			i = next
		}
	}
	tb.buckets, tb.bits = buckets, bits
}

// dedupStrings rebuilds the string table from the strings the types and the
// .BTF.ext section reference, in visiting order, and rewrites every string
// offset. The empty string stays at offset 0. Unique strings are left alone.
func (d *dedup) dedupStrings() error {
	s := d.spec
	if s.stringsDeduped {
		return nil
	}

	set := newStrSet(s.Strings)
	remap := func(off *uint32) error {
		if *off == 0 {
			return nil
		}
		str, err := s.String(*off)
		if err != nil {
			return withErrno(err)
		}
		*off = set.add(str)
		return nil
	}

	for id := 1; id < len(s.types); id++ {
		if err := s.cached(id).visitStrOffs(remap); err != nil {
			return err
		}
	}
	if d.ext != nil {
		if err := visitExtStrOffs(d.ext, remap); err != nil {
			return withErrno(err)
		}
	}

	s.setStrings(set.data)
	s.stringsDeduped = true
	return nil
}

// strSet is a string table that stores each string once.
type strSet struct {
	data []byte
	offs map[string]uint32
}

// newStrSet returns a set that holds only the empty string, sized for a
// table rebuilt from the table strs: the dedup keeps the strings the types
// reference, which are usually some of the strings of strs, each once.
func newStrSet(strs []byte) *strSet {
	data := make([]byte, 1, max(len(strs), 1))
	offs := make(map[string]uint32, bytes.Count(strs, []byte{0}))
	offs[""] = 0
	return &strSet{data: data, offs: offs}
}

// add returns the offset of str, appending it if it is new.
func (ss *strSet) add(str string) uint32 {
	if off, ok := ss.offs[str]; ok {
		return off
	}
	off := uint32(len(ss.data))
	ss.data = append(append(ss.data, str...), 0)
	ss.offs[str] = off
	return off
}

// visitStrOffs calls fn with a pointer to every string offset of t: its name,
// then the names of its members, enum values or parameters. The LOC kinds
// have only a name.
func (t *Type) visitStrOffs(fn func(off *uint32) error) error {
	if err := fn(&t.NameOff); err != nil {
		return err
	}
	switch t.Kind {
	case KindStruct, KindUnion:
		for i := range t.Members {
			if err := fn(&t.Members[i].NameOff); err != nil {
				return err
			}
		}
	case KindEnum:
		for i := range t.Enums {
			if err := fn(&t.Enums[i].NameOff); err != nil {
				return err
			}
		}
	case KindEnum64:
		for i := range t.Enum64s {
			if err := fn(&t.Enum64s[i].NameOff); err != nil {
				return err
			}
		}
	case KindFuncProto:
		for i := range t.Params {
			if err := fn(&t.Params[i].NameOff); err != nil {
				return err
			}
		}
	}
	return nil
}

// compactTypes keeps only the canonical types, in order, and records each
// one's new ID in hypot.
func (d *dedup) compactTypes() error {
	for id := range d.hypot {
		d.hypot[id] = unprocessedID
	}
	d.hypot[0] = 0

	types := d.spec.types
	kept := 1
	for id := 1; id < len(types); id++ {
		if d.canon[id] != uint32(id) {
			continue
		}
		d.hypot[id] = uint32(kept)
		types[kept].Store(types[id].Load())
		kept++
	}
	d.spec.types = types[:kept]
	return nil
}

// remapTypeID rewrites an original type ID to the final ID of its canonical
// type.
func (d *dedup) remapTypeID(id *uint32) error {
	if *id >= uint32(len(d.canon)) {
		return fmt.Errorf("%w: type id %d out of range", syscall.EINVAL, *id)
	}
	newID := d.hypot[d.resolveTypeID(*id)]
	if newID > maxNrTypes {
		return fmt.Errorf("%w: type id %d has no final id", syscall.EINVAL, *id)
	}
	*id = newID
	return nil
}

// remapTypes rewrites the type IDs of the kept types and of the .BTF.ext
// records to their final IDs.
func (d *dedup) remapTypes() error {
	for id := 1; id < len(d.spec.types); id++ {
		if err := d.typ(uint32(id)).VisitTypeIDs(d.remapTypeID); err != nil {
			return err
		}
	}
	if d.ext == nil {
		return nil
	}
	if err := visitExtTypeIDs(d.ext, d.remapTypeID); err != nil {
		return withErrno(err)
	}
	return nil
}

// withErrno wraps err with EINVAL unless it already carries an errno.
func withErrno(err error) error {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return err
	}
	return fmt.Errorf("%w: %v", syscall.EINVAL, err)
}
