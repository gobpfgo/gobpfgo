// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

package btf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// layoutBytes returns a kind layout section of n entries, all zero but for
// the kinds in sizes, each mapped to its info_sz and elem_sz. The flags are
// zero, so the section reads the same in both byte orders.
func layoutBytes(n int, sizes map[Kind][2]uint8) []byte {
	b := make([]byte, n*layoutEntrySize)
	for kind, sz := range sizes {
		b[int(kind)*layoutEntrySize] = sz[0]
		b[int(kind)*layoutEntrySize+1] = sz[1]
	}
	return b
}

// layoutBlob encodes types and strs in order and adds layout between the
// types and the strings, unless it is nil.
func layoutBlob(t *testing.T, order binary.ByteOrder, types []Type, strs []byte, layout []byte) []byte {
	t.Helper()

	built, err := NewSpec(order, types, strs)
	mustSucceed(t, "NewSpec", err)
	if layout == nil {
		return built.Raw()
	}
	return withLayout(built.Raw(), order, layout)
}

// otherOrder returns the byte order that is not the host's, in which libbpf
// byte-swaps a blob as it parses it.
func otherOrder() binary.ByteOrder {
	if hostSwap {
		return binary.LittleEndian
	}
	return binary.BigEndian
}

// hostOrder returns the host's byte order as one that can append.
func hostOrder() binary.ByteOrder {
	if hostSwap {
		return binary.BigEndian
	}
	return binary.LittleEndian
}

// checkErr fails the test unless err wraps errno and its message starts
// with prefix.
func checkErr(t *testing.T, what string, err error, errno syscall.Errno, prefix string) {
	t.Helper()

	if !errors.Is(err, errno) || !strings.HasPrefix(fmt.Sprint(err), prefix) {
		t.Errorf("%s = %v, want %v starting with %q", what, err, errno, prefix)
	}
}

// TestInfoWordWideKindVlen parses, decodes, encodes and walks types whose
// info word needs libbpf's 7-bit kind and 24-bit vlen: a kind past 31,
// sized from the kind layout section, with a vlen past 65535 and the kind
// flag, and a LOC_PROTO of 70000 parameters.
func TestInfoWordWideKindVlen(t *testing.T) {
	const wide, vlen = Kind(100), 70000
	strs, off := testStrings("int", "wide")
	params := make([]uint32, vlen)
	for i := range params {
		params[i] = uint32(i % 3)
	}
	payload := []byte{1, 2, 3, 4}
	types := []Type{
		{Kind: KindVoid},
		{NameOff: off["int"], Kind: KindInt, SizeOrType: 4, Int: &Int{Encoding: 32}},
		{NameOff: off["wide"], Kind: wide, KindFlag: true, Vlen: vlen, SizeOrType: 7, Raw: payload},
		{Kind: KindLocProto, LocProto: params},
	}
	layout := layoutBytes(int(wide)+1, map[Kind][2]uint8{wide: {4, 0}})
	const wantInfo = 1<<31 | uint32(wide)<<24 | vlen

	order := hostOrder()
	blob := layoutBlob(t, order, types, strs, layout)
	recordStart := builtHdrLen + 16
	if got := order.Uint32(blob[recordStart+4:]); got != wantInfo {
		t.Fatalf("encoded info word = %#x, want %#x", got, wantInfo)
	}

	spec := parseOrder(t, blob, order)
	checkRecordReads(t, spec)
	w := spec.Type(2)
	if w.Kind != wide || !w.KindFlag || w.Vlen != vlen || w.Info != wantInfo || w.SizeOrType != 7 ||
		w.Name != "wide" || !bytes.Equal(w.Raw, payload) {
		t.Fatalf("wide type = %+v", w)
	}
	if got := infoWord(w); got != wantInfo {
		t.Errorf("infoWord = %#x, want %#x", got, wantInfo)
	}
	if got := AppendType(nil, w, order.(binary.AppendByteOrder)); !bytes.Equal(got, blob[recordStart:recordStart+16]) {
		t.Errorf("AppendType = %x, want the parsed record %x", got, blob[recordStart:recordStart+16])
	}
	proto := spec.Type(3)
	if proto.Vlen != vlen || !slices.Equal(proto.LocProto, params) {
		t.Fatalf("LOC_PROTO vlen %d with %d parameters, want %d", proto.Vlen, len(proto.LocProto), vlen)
	}
	err := spec.WalkRefs(2, func(id uint32, kind Kind, refs []uint32) error {
		switch {
		case id == 2 && (kind != wide || len(refs) != 0):
			t.Errorf("WalkRefs: type 2 is %v with %d refs, want %v with none", kind, len(refs), wide)
		case id == 3 && !slices.Equal(refs, params):
			t.Errorf("WalkRefs: LOC_PROTO has %d refs, want its %d parameters", len(refs), vlen)
		}
		return nil
	})
	mustSucceed(t, "WalkRefs", err)

	// A rebuilt blob keeps both records and the layout section, so it
	// parses back to the same types.
	_, err = spec.AddPtr(2)
	mustSucceed(t, "AddPtr", err)
	again := parseOrder(t, spec.Raw(), order)
	if got := again.Type(2); got.Info != wantInfo || !bytes.Equal(got.Raw, payload) {
		t.Errorf("rebuilt wide type = %+v", got)
	}
	if got := again.Type(3); got.Vlen != vlen || !slices.Equal(got.LocProto, params) {
		t.Errorf("rebuilt LOC_PROTO has vlen %d", got.Vlen)
	}

	// The LOC_PROTO alone, in both byte orders.
	for _, order := range byteOrders {
		spec := parseOrder(t, layoutBlob(t, order, []Type{types[0], types[1], types[3]}, strs, nil), order)
		if got := spec.Type(2); got.Vlen != vlen || !slices.Equal(got.LocProto, params) {
			t.Errorf("%v: LOC_PROTO has vlen %d", order, got.Vlen)
		}
	}
}

// TestKindLayoutSizesUnknownKind sizes records of a kind the parser does
// not model from the kind layout section, as libbpf's
// btf_type_size_unknown does, and refuses what it refuses.
func TestKindLayoutSizesUnknownKind(t *testing.T) {
	strs, off := testStrings("int", "x")
	intType := Type{NameOff: off["int"], Kind: KindInt, SizeOrType: 4, Int: &Int{Encoding: 32}}
	twenty := bytes.Repeat([]byte{0xab}, 20)
	cases := []struct {
		name   string
		typ    Type
		layout []byte
		errno  syscall.Errno
		prefix string
		raw    []byte
	}{
		{
			name:   "sized",
			typ:    Type{NameOff: off["x"], Kind: 23, Vlen: 3, Raw: twenty},
			layout: layoutBytes(24, map[Kind][2]uint8{23: {8, 4}}),
			raw:    twenty,
		},
		{
			name:   "no layout",
			typ:    Type{Kind: 23},
			errno:  syscall.EINVAL,
			prefix: "btf: unsupported BTF_KIND: 23: ",
		},
		{
			name:   "no entry",
			typ:    Type{Kind: 23},
			layout: layoutBytes(23, nil),
			errno:  syscall.EINVAL,
			prefix: "btf: unsupported BTF_KIND: 23: ",
		},
		{
			name:   "info_sz",
			typ:    Type{Kind: 23, Raw: []byte{0, 0, 0, 0}},
			layout: layoutBytes(24, map[Kind][2]uint8{23: {2, 0}}),
			errno:  syscall.EINVAL,
			prefix: "btf: unsupported info_sz 2 for kind 23: ",
		},
		{
			name:   "elem_sz",
			typ:    Type{Kind: 23, Vlen: 1, Raw: make([]byte, 8)},
			layout: layoutBytes(24, map[Kind][2]uint8{23: {0, 6}}),
			errno:  syscall.EINVAL,
			prefix: "btf: unsupported elem_sz 6 for kind 23: ",
		},
		{
			name:   "cut short",
			typ:    Type{Kind: 23, Vlen: 3, Raw: twenty[:16]},
			layout: layoutBytes(24, map[Kind][2]uint8{23: {8, 4}}),
			prefix: "btf: type 2: kind(23) payload out of bounds",
		},
		{
			name:   "bad name",
			typ:    Type{NameOff: 99, Kind: 23},
			layout: layoutBytes(24, nil),
			errno:  syscall.EINVAL,
			prefix: "btf: type [2]: invalid type name (string offset 99): ",
		},
		{
			name:   "kind 0 without a layout",
			typ:    Type{Kind: KindVoid},
			errno:  syscall.EINVAL,
			prefix: "btf: unsupported BTF_KIND: 0: ",
		},
		{
			name:   "kind 0",
			typ:    Type{Kind: KindVoid},
			layout: layoutBytes(1, nil),
		},
		{
			name:   "kind 0 with a payload",
			typ:    Type{Kind: KindVoid, Raw: []byte{1, 2, 3, 4}},
			layout: layoutBytes(1, map[Kind][2]uint8{0: {4, 0}}),
			raw:    []byte{1, 2, 3, 4},
		},
		{
			name:   "partial layout entry",
			typ:    Type{Kind: KindPtr, SizeOrType: 1},
			layout: layoutBytes(2, nil)[:6],
			errno:  syscall.EINVAL,
			prefix: "btf: invalid BTF kind layout section: ",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			order := hostOrder()
			blob := layoutBlob(t, order, []Type{{Kind: KindVoid}, intType, c.typ}, strs, c.layout)
			spec, err := Parse(blob, order)
			if c.prefix != "" {
				if c.errno == 0 {
					if err == nil || !strings.HasPrefix(err.Error(), c.prefix) {
						t.Fatalf("Parse = %v, want %q", err, c.prefix)
					}
					return
				}
				checkErr(t, "Parse", err, c.errno, c.prefix)
				return
			}
			mustSucceed(t, "Parse", err)
			got := spec.Type(2)
			if got.Kind != c.typ.Kind || got.Vlen != c.typ.Vlen || !bytes.Equal(got.Raw, c.raw) || (c.raw == nil) != (got.Raw == nil) {
				t.Fatalf("type 2 = %+v, want kind %v, vlen %d and raw %x", got, c.typ.Kind, c.typ.Vlen, c.raw)
			}
			if !bytes.Equal(spec.Raw(), blob) {
				t.Error("Raw differs from the parsed blob")
			}
			checkRecordReads(t, spec)
		})
	}
}

// TestKindLayoutByteOrder refuses a record of a kind the parser does not
// model in a blob of the other byte order than the host's, as libbpf cannot
// byte-swap its payload, and takes the same record in the host's order.
func TestKindLayoutByteOrder(t *testing.T) {
	strs, _ := testStrings()
	types := []Type{{Kind: KindVoid}, {Kind: 23, Raw: []byte{1, 2, 3, 4}}}
	layout := layoutBytes(24, map[Kind][2]uint8{23: {4, 0}})

	_, err := Parse(layoutBlob(t, otherOrder(), types, strs, layout), otherOrder())
	checkErr(t, "Parse in the other byte order", err, syscall.EINVAL, "btf: unsupported BTF_KIND:23: ")
	parseOrder(t, layoutBlob(t, hostOrder(), types, strs, layout), hostOrder())

	// Kind 0 is not byte-swapped either.
	types[1] = Type{Kind: KindVoid}
	_, err = Parse(layoutBlob(t, otherOrder(), types, strs, layoutBytes(1, nil)), otherOrder())
	checkErr(t, "Parse of a kind 0 record in the other byte order", err, syscall.EINVAL, "btf: unsupported BTF_KIND:0: ")
}

// TestKindLayoutSplit sizes a split spec's record of a kind the parser does
// not model from its base's layout section when it has none of its own, and
// from its own when it has one, as btf_type_size_unknown does.
func TestKindLayoutSplit(t *testing.T) {
	order := hostOrder()
	strs, off := testStrings("int")
	baseTypes := []Type{{Kind: KindVoid}, {NameOff: off["int"], Kind: KindInt, SizeOrType: 4, Int: &Int{Encoding: 32}}}
	sized := layoutBytes(24, map[Kind][2]uint8{23: {4, 0}})
	base := parseOrder(t, layoutBlob(t, order, baseTypes, strs, sized), order)
	plainBase := parseOrder(t, layoutBlob(t, order, baseTypes, strs, nil), order)

	// The split type is named with the base's "int" and holds 4 bytes.
	splitTypes := []Type{{Kind: KindVoid}, {NameOff: off["int"], Kind: 23, Raw: []byte{9, 8, 7, 6}}}
	split, err := ParseSplit(layoutBlob(t, order, splitTypes, nil, nil), order, base)
	mustSucceed(t, "ParseSplit on a base with a layout section", err)
	if got := split.Type(2); got.Kind != 23 || got.Name != "int" || !bytes.Equal(got.Raw, []byte{9, 8, 7, 6}) {
		t.Fatalf("split type = %+v", got)
	}

	_, err = ParseSplit(layoutBlob(t, order, splitTypes, nil, nil), order, plainBase)
	checkErr(t, "ParseSplit on a base without a layout section", err, syscall.EINVAL, "btf: unsupported BTF_KIND: 23: ")

	// The split spec's own layout section, without an entry for kind 23,
	// wins over the base's.
	_, err = ParseSplit(layoutBlob(t, order, splitTypes, nil, layoutBytes(23, nil)), order, base)
	checkErr(t, "ParseSplit with a layout section of its own", err, syscall.EINVAL, "btf: unsupported BTF_KIND: 23: ")
	split, err = ParseSplit(layoutBlob(t, order, splitTypes, nil, sized), order, plainBase)
	mustSucceed(t, "ParseSplit with a layout section of its own on a base without", err)
	if got := split.Type(2); !bytes.Equal(got.Raw, []byte{9, 8, 7, 6}) {
		t.Fatalf("split type = %+v", got)
	}
}

// TestUnknownKindConsumers checks what the spec's consumers make of a type
// of a kind past KindMax: no type IDs, a byte-for-byte rebuild and copy,
// and the refusals of Dedup and MergeSplit and of Sanitize when it strips
// the layout section the type needs.
func TestUnknownKindConsumers(t *testing.T) {
	order := hostOrder()
	strs, off := testStrings("int", "x")
	types := []Type{
		{Kind: KindVoid},
		{NameOff: off["int"], Kind: KindInt, SizeOrType: 4, Int: &Int{Encoding: 32}},
		{NameOff: off["x"], Kind: 23, Vlen: 1, SizeOrType: 1, Raw: []byte{1, 0, 0, 0, 2, 0, 0, 0}},
		{Kind: KindPtr, SizeOrType: 2},
	}
	blob := layoutBlob(t, order, types, strs, layoutBytes(24, map[Kind][2]uint8{23: {4, 4}}))
	parse := func() *Spec { return parseOrder(t, blob, order) }

	spec := parse()
	x := spec.Type(2)
	_ = x.VisitTypeIDs(func(*uint32) error {
		t.Error("VisitTypeIDs reported a type ID of a raw payload")
		return nil
	})
	clone := x.Clone()
	clone.Raw[0] = 0xff
	if x.Raw[0] != 1 {
		t.Error("Clone shares the raw payload")
	}

	_, err := spec.Dedup(nil)
	checkErr(t, "Dedup", err, syscall.EINVAL, "btf: dedup: invalid argument: type 2 has kind 23")
	_, err = MergeSplit(parse(), parse())
	checkErr(t, "MergeSplit", err, syscall.EOPNOTSUPP, "btf: merge split BTF: type 2 has kind 23")

	all := KernelFeatures{DeclTag: true, TypeTag: true, Enum64: true, QmarkDatasec: true, Float: true, Func: true, Datasec: true, GlobalFunc: true, Layout: true}
	got, err := parse().Sanitize(all)
	mustSucceed(t, "Sanitize with the layout section", err)
	if !bytes.Equal(got, blob) {
		t.Error("Sanitize with every feature changed the blob")
	}
	noLayout := all
	noLayout.Layout = false
	_, err = parse().Sanitize(noLayout)
	checkErr(t, "Sanitize without the layout section", err, syscall.EINVAL, "btf: unsupported BTF_KIND: 23: ")

	// A rebuilt blob writes the raw record back as it was parsed.
	spec = parse()
	_, err = spec.AddVar("v", VarGlobalAllocated, 1)
	mustSucceed(t, "AddVar", err)
	record := blob[builtHdrLen+16 : builtHdrLen+16+20]
	if !bytes.Contains(spec.Raw(), record) {
		t.Errorf("rebuilt blob lost the raw record %x", record)
	}
	if got := parseOrder(t, spec.Raw(), order).Type(2); !bytes.Equal(got.Raw, x.Raw) {
		t.Errorf("rebuilt raw payload = %x, want %x", got.Raw, x.Raw)
	}
}

// locTypes returns types with every LOC kind: an int, two LOC_PARAMs, a
// LOC_PROTO of both and an unlocated parameter, a function and a LOCSEC of
// two of its sites, with their string table.
func locTypes() ([]Type, []byte) {
	strs, off := testStrings("int", "f", "inline.text")
	return []Type{
		{Kind: KindVoid},
		{NameOff: off["int"], Kind: KindInt, SizeOrType: 4, Int: &Int{Encoding: 1<<24 | 32}},
		{Kind: KindLocParam, SizeOrType: 8, LocParam: &LocParam{Flags: 0x8, Values: []uint32{5}}},
		{Kind: KindLocParam, SizeOrType: 4, LocParam: &LocParam{Flags: 0x3, Values: []uint32{0xffffffff, 0x7fffffff}}},
		{Kind: KindLocProto, LocProto: []uint32{2, 0, 3}},
		{Kind: KindFuncProto, SizeOrType: 1},
		{NameOff: off["f"], Kind: KindFunc, Vlen: FuncGlobal, SizeOrType: 5},
		{NameOff: off["inline.text"], Kind: KindLocSec, LocSec: []Loc{{Func: 6, LocProto: 4, Offset: 0x10}, {Func: 6, LocProto: 4, Offset: 0x20}}},
	}, strs
}

// TestLocKinds encodes, parses, decodes and walks the LOC_PARAM, LOC_PROTO
// and LOCSEC kinds in both byte orders, with libbpf's payloads.
func TestLocKinds(t *testing.T) {
	if KindLocParam.String() != "loc_param" || KindLocProto.String() != "loc_proto" || KindLocSec.String() != "locsec" {
		t.Errorf("kind names %v, %v, %v", KindLocParam, KindLocProto, KindLocSec)
	}
	types, strs := locTypes()
	for _, order := range byteOrders {
		t.Run(order.String(), func(t *testing.T) {
			blob := layoutBlob(t, order, types, strs, nil)
			// The second LOC_PARAM: the header, the flags and its two
			// values, after the int's 16 bytes and the first's 20.
			rec := blob[builtHdrLen+36:]
			want := []uint32{0, uint32(KindLocParam)<<24 | 2, 4, 0x3, 0xffffffff, 0x7fffffff}
			for i, w := range want {
				if got := order.Uint32(rec[4*i:]); got != w {
					t.Fatalf("LOC_PARAM word %d = %#x, want %#x", i, got, w)
				}
			}

			spec := parseOrder(t, blob, order)
			checkRecordReads(t, spec)
			for id := uint32(1); id < spec.TypeCnt(); id++ {
				got, want := spec.Type(id), types[id]
				if got.Kind != want.Kind || got.SizeOrType != want.SizeOrType || got.Vlen != vlenOf(&want) {
					t.Errorf("type %d = %+v, want %+v", id, got, want)
				}
			}
			if p := spec.Type(3).LocParam; p == nil || p.Flags != 0x3 || !slices.Equal(p.Values, []uint32{0xffffffff, 0x7fffffff}) {
				t.Errorf("LOC_PARAM payload = %+v", p)
			}
			if got := spec.Type(4).LocProto; !slices.Equal(got, []uint32{2, 0, 3}) {
				t.Errorf("LOC_PROTO payload = %v", got)
			}
			if got := spec.Type(7); got.Name != "inline.text" || !slices.Equal(got.LocSec, types[7].LocSec) {
				t.Errorf("LOCSEC = %+v", got)
			}

			var refs []uint32
			_ = spec.Type(7).VisitTypeIDs(func(id *uint32) error {
				refs = append(refs, *id)
				return nil
			})
			if !slices.Equal(refs, []uint32{6, 4, 6, 4}) {
				t.Errorf("LOCSEC type IDs = %v, want each FUNC then LOC_PROTO", refs)
			}
			if _, err := spec.SizeOf(2); err == nil {
				t.Error("SizeOf a LOC_PARAM succeeded, as btf__resolve_size does not")
			}

			rebuilt, err := NewSpec(order, spec.AllTypes(), spec.Strings)
			mustSucceed(t, "NewSpec of the parsed types", err)
			if !bytes.Equal(rebuilt.Raw(), blob) {
				t.Error("the parsed types encode to another blob")
			}
		})
	}
}

// TestLocKindsSanity checks the references libbpf's btf_validate_type checks
// for the LOC kinds: a LOC_PROTO's parameters and a LOCSEC's FUNC and
// LOC_PROTO, but neither a LOC_PARAM's size nor its values.
func TestLocKindsSanity(t *testing.T) {
	cases := []struct {
		name   string
		change func(types []Type)
		prefix string
	}{
		{"loc_param_size", func(types []Type) { types[2].SizeOrType = 99 }, ""},
		{"loc_param_name", func(types []Type) { types[2].NameOff = 99 }, "btf: type [2]: invalid type name (string offset 99): "},
		{"loc_proto_param", func(types []Type) { types[4].LocProto[1] = 99 }, "btf: type [4]: invalid referenced type ID 99: "},
		{"locsec_func", func(types []Type) { types[7].LocSec[1].Func = 99 }, "btf: type [7]: invalid referenced type ID 99: "},
		{"locsec_loc_proto", func(types []Type) { types[7].LocSec[0].LocProto = 98 }, "btf: type [7]: invalid referenced type ID 98: "},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			types, strs := locTypes()
			c.change(types)
			_, err := Parse(layoutBlob(t, binary.LittleEndian, types, strs, nil), binary.LittleEndian)
			if c.prefix == "" {
				mustSucceed(t, "Parse", err)
				return
			}
			checkErr(t, "Parse", err, syscall.EINVAL, c.prefix)
		})
	}

	// A LOCSEC cut short at the end of the type section.
	types, strs := locTypes()
	blob := layoutBlob(t, binary.LittleEndian, types, strs, nil)
	binary.LittleEndian.PutUint32(blob[12:], binary.LittleEndian.Uint32(blob[12:])-4)
	if _, err := Parse(blob, binary.LittleEndian); err == nil || !strings.HasPrefix(err.Error(), "btf: type 7: locs out of bounds") {
		t.Errorf("Parse of a LOCSEC cut short = %v", err)
	}
}

// TestLocKindsDedup deduplicates the LOC kinds as libbpf does: equal
// LOC_PARAMs merge, LOC_PROTOs merge once their LOC_PARAMs have, and a
// LOCSEC is never merged but has its type IDs rewritten.
func TestLocKindsDedup(t *testing.T) {
	strs, off := testStrings("int", "f", "inline.text")
	reg := func(v uint32) *LocParam { return &LocParam{Flags: 0x8, Values: []uint32{v}} }
	locs := func() []Loc { return []Loc{{Func: 8, LocProto: 5, Offset: 0x10}, {Func: 8, LocProto: 6, Offset: 0x20}} }
	types := []Type{
		{Kind: KindVoid},
		{NameOff: off["int"], Kind: KindInt, SizeOrType: 4, Int: &Int{Encoding: 32}},
		{Kind: KindLocParam, SizeOrType: 8, LocParam: reg(5)},
		{Kind: KindLocParam, SizeOrType: 8, LocParam: reg(5)},
		{Kind: KindLocParam, SizeOrType: 8, LocParam: reg(6)},
		{Kind: KindLocProto, LocProto: []uint32{2, 4}},
		{Kind: KindLocProto, LocProto: []uint32{3, 4}},
		{Kind: KindFuncProto, SizeOrType: 1},
		{NameOff: off["f"], Kind: KindFunc, Vlen: FuncGlobal, SizeOrType: 7},
		{NameOff: off["inline.text"], Kind: KindLocSec, LocSec: locs()},
		{NameOff: off["inline.text"], Kind: KindLocSec, LocSec: locs()},
	}
	spec := buildSpec(t, types, string(strs))
	checkRemap(t, dedupSpec(t, spec, nil), []uint32{0, 1, 2, 2, 3, 4, 4, 5, 6, 7, 8})

	want := []Loc{{Func: 6, LocProto: 4, Offset: 0x10}, {Func: 6, LocProto: 4, Offset: 0x20}}
	for _, id := range []uint32{7, 8} {
		if got := spec.Type(id); got.Kind != KindLocSec || !slices.Equal(got.LocSec, want) {
			t.Errorf("type %d = %+v, want a LOCSEC of %v", id, got, want)
		}
	}
	if got := spec.Type(4).LocProto; !slices.Equal(got, []uint32{2, 3}) {
		t.Errorf("LOC_PROTO = %v, want [2 3]", got)
	}
}

// TestStrSec checks the string section as libbpf's btf_parse_str_sec does.
func TestStrSec(t *testing.T) {
	order := binary.LittleEndian
	intType := func(nameOff uint32) []Type {
		return []Type{{Kind: KindVoid}, {NameOff: nameOff, Kind: KindInt, SizeOrType: 4, Int: &Int{Encoding: 32}}}
	}
	blob := func(types []Type, strs string) []byte {
		return layoutBlob(t, order, types, []byte(strs), nil)
	}
	emptyStrs := func(raw []byte) []byte {
		order.PutUint32(raw[20:], 0)
		return raw
	}

	_, err := Parse(blob(intType(1), "\x00int"), order)
	checkErr(t, "Parse without a terminating NUL", err, syscall.EINVAL, "btf: invalid BTF string section: ")
	_, err = Parse(blob(intType(2), "x\x00int\x00"), order)
	checkErr(t, "Parse of a table that does not start with a NUL", err, syscall.EINVAL,
		"btf: malformed BTF string section, did you forget to provide base BTF?: ")
	_, err = Parse(emptyStrs(blob(intType(0), "")), order)
	checkErr(t, "Parse of an empty table", err, syscall.EINVAL, "btf: invalid BTF string section: ")

	// A split spec may have an empty table, or one that starts with a
	// string, but not one without its terminating NUL.
	base := buildSpec(t, intType(1), "\x00int\x00")
	ptr := []Type{{Kind: KindVoid}, {Kind: KindPtr, SizeOrType: 1}}
	_, err = ParseSplit(emptyStrs(blob(ptr, "")), order, base)
	mustSucceed(t, "ParseSplit of an empty table", err)
	split, err := ParseSplit(blob([]Type{{Kind: KindVoid}, {NameOff: 5, Kind: KindTypedef, SizeOrType: 1}}, "my_t\x00"), order, base)
	mustSucceed(t, "ParseSplit of a table that starts with a string", err)
	if got := split.Type(2).Name; got != "my_t" {
		t.Errorf("split typedef name = %q, want my_t", got)
	}
	_, err = ParseSplit(blob(ptr, "my_t"), order, base)
	checkErr(t, "ParseSplit without a terminating NUL", err, syscall.EINVAL, "btf: invalid BTF string section: ")

	// libbpf's limit is BTF_MAX_STR_OFFSET, not the uapi
	// BTF_MAX_NAME_OFFSET: a table whose last offset is past 0xffffff
	// parses.
	big := make([]byte, 0xffffff+2)
	copy(big[1:], "int")
	if _, err := Parse(blob(intType(1), string(big)), order); err != nil {
		t.Errorf("Parse of a %d-byte table: %v", len(big), err)
	}
	for n, ok := range map[uint64]bool{0: false, 1: true, 0xffffff + 2: true, maxStrOffset + 1: true, maxStrOffset + 2: false} {
		if strSecLenOK(n) != ok {
			t.Errorf("strSecLenOK(%#x) = %v, want %v", n, !ok, ok)
		}
	}
}

// extHeaderBytes returns a little-endian .BTF.ext of size bytes whose header
// has the given version, flags and header length and empty function and
// line info, followed by zeroes.
func extHeaderBytes(size int, version, flags uint8, hdrLen uint32) []byte {
	data := make([]byte, size)
	if size >= 2 {
		binary.LittleEndian.PutUint16(data, extMagic)
	}
	if size >= extHdrLenEnd {
		data[2], data[3] = version, flags
		binary.LittleEndian.PutUint32(data[4:], hdrLen)
	}
	return data
}

// TestExtHeaderChecks checks the .BTF.ext header as btf_ext_parse does: its
// errno for a short blob, a bad magic, another version, flags, a header
// past the data or reaching its end and one without the line info fields,
// and a 24-byte header, which has no CO-RE relocation fields and parses.
func TestExtHeaderChecks(t *testing.T) {
	badMagic := extHeaderBytes(40, 1, 0, 32)
	badMagic[0] = 0
	for _, tc := range []struct {
		name  string
		data  []byte
		errno syscall.Errno
	}{
		{"short", extHeaderBytes(7, 1, 0, 0), syscall.EINVAL},
		{"magic", badMagic, syscall.EINVAL},
		{"version", extHeaderBytes(40, 2, 0, 32), syscall.ENOTSUP},
		{"flags", extHeaderBytes(40, 1, 1, 32), syscall.ENOTSUP},
		{"past the data", extHeaderBytes(32, 1, 0, 40), syscall.EINVAL},
		{"no data", extHeaderBytes(32, 1, 0, 32), syscall.EINVAL},
		{"no line info", extHeaderBytes(32, 1, 0, 16), syscall.EINVAL},
		{"24 bytes", extHeaderBytes(28, 1, 0, 24), 0},
	} {
		hdrLen, err := extHeader(tc.data, binary.LittleEndian)
		if tc.errno == 0 {
			if err != nil || hdrLen != extHeaderMinLen {
				t.Errorf("%s: extHeader = %d, %v; want %d", tc.name, hdrLen, err, extHeaderMinLen)
			}
			continue
		}
		if !errors.Is(err, tc.errno) {
			t.Errorf("%s: extHeader error = %v, want %v", tc.name, err, tc.errno)
		}
	}
}

// TestParseExtShortHeader parses .BTF.ext blobs with a 24-byte header,
// whose last 4 bytes of data would be the CO-RE fields of a longer header:
// without subsections it parses empty, and a function info subsection that
// holds only its record size is EINVAL, as btf_ext_parse_sec_info refuses
// one without records.
func TestParseExtShortHeader(t *testing.T) {
	spec, err := NewSpec(binary.LittleEndian, nil, []byte{0})
	if err != nil {
		t.Fatalf("NewSpec: %v", err)
	}
	empty := extHeaderBytes(28, 1, 0, extHeaderMinLen)
	if ext, err := ParseExt(empty, spec, binary.LittleEndian); err != nil || len(ext.FuncInfos)+len(ext.LineInfos)+len(ext.CoreRelos) != 0 {
		t.Errorf("empty subsections: ParseExt = %+v, %v; want no records", ext, err)
	}

	recSizeOnly := extHeaderBytes(28, 1, 0, extHeaderMinLen)
	binary.LittleEndian.PutUint32(recSizeOnly[12:], 4)
	binary.LittleEndian.PutUint32(recSizeOnly[24:], FuncInfoMinSize)
	if _, err := ParseExt(recSizeOnly, spec, binary.LittleEndian); !errors.Is(err, syscall.EINVAL) {
		t.Errorf("record size only: ParseExt error = %v, want EINVAL", err)
	}
}
