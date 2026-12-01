// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

package btf

import (
	"encoding/binary"
	"errors"
	"reflect"
	"slices"
	"syscall"
	"testing"
)

// extTestSec is one section block of a .BTF.ext subsection for extBlob: its
// name offset and its records, each a list of 32-bit words, zero-padded to
// the subsection's record size.
type extTestSec struct {
	nameOff uint32
	records [][]uint32
}

// extTestSub is a .BTF.ext subsection for extBlob: its record size and its
// section blocks. A subsection without blocks is left out.
type extTestSub struct {
	recSize uint32
	secs    []extTestSec
}

// extBlob returns a .BTF.ext in order with a 32-byte header and the
// function, line and CO-RE subsections subs, laid out one after the other.
func extBlob(order binary.ByteOrder, subs [3]extTestSub) []byte {
	var body []byte
	appendWord := func(v uint32) {
		var w [4]byte
		order.PutUint32(w[:], v)
		body = append(body, w[:]...)
	}
	hdr := make([]byte, extHeaderSize)
	order.PutUint16(hdr, extMagic)
	hdr[2] = 1
	order.PutUint32(hdr[4:], extHeaderSize)
	for i, sub := range subs {
		if len(sub.secs) == 0 {
			continue
		}
		start := len(body)
		appendWord(sub.recSize)
		for _, sec := range sub.secs {
			appendWord(sec.nameOff)
			appendWord(uint32(len(sec.records)))
			for _, rec := range sec.records {
				words := make([]uint32, sub.recSize/4)
				copy(words, rec)
				for _, w := range words {
					appendWord(w)
				}
			}
		}
		order.PutUint32(hdr[extFuncInfoField+8*i:], uint32(start))
		order.PutUint32(hdr[extFuncInfoField+8*i+4:], uint32(len(body)-start))
	}
	return append(hdr, body...)
}

// extTestStrings is the string table of extTestSpec: "prog" at offset 1.
var extTestStrings = []byte("\x00prog\x00")

// extTestSpec returns a BTF spec whose only string is "prog", at offset 1.
func extTestSpec(t *testing.T) *Spec {
	t.Helper()

	spec, err := NewSpec(binary.LittleEndian, nil, extTestStrings)
	if err != nil {
		t.Fatalf("NewSpec: %v", err)
	}
	return spec
}

// extTestSubs returns subsections with a block named "prog", one named by
// the empty string and one named past the string table, each with records
// of the minimum size, or of that size plus extra bytes.
func extTestSubs(extra uint32) [3]extTestSub {
	secs := func(rec []uint32) []extTestSec {
		return []extTestSec{
			{1, [][]uint32{rec}},
			{0, [][]uint32{rec, rec}},
			{uint32(len(extTestStrings)) + 100, [][]uint32{rec}},
		}
	}
	return [3]extTestSub{
		{FuncInfoMinSize + extra, secs([]uint32{8, 2})},
		{LineInfoMinSize + extra, secs([]uint32{16, 1, 1, 7})},
		{CoreReloMinSize + extra, secs([]uint32{24, 2, 1, 0})},
	}
}

// TestParseExtSectionNames parses a .BTF.ext whose subsections each have a
// block named "prog", one named by the empty string and one whose name is
// past the string table. libbpf's btf_ext__new does not read the names and
// bpf_object__init_btf skips both kinds of block, so ParseExt keeps every
// block, the last two with an empty name, and their records.
func TestParseExtSectionNames(t *testing.T) {
	spec := extTestSpec(t)
	ext, err := ParseExt(extBlob(binary.LittleEndian, extTestSubs(0)), spec)
	if err != nil {
		t.Fatalf("ParseExt: %v", err)
	}

	want := []string{"prog", "", ""}
	var funcNames, lineNames, coreNames []string
	for _, s := range ext.FuncInfos {
		funcNames = append(funcNames, s.Section)
	}
	for _, s := range ext.LineInfos {
		lineNames = append(lineNames, s.Section)
	}
	for _, s := range ext.CoreRelos {
		coreNames = append(coreNames, s.Section)
	}
	for _, got := range [][]string{funcNames, lineNames, coreNames} {
		if !slices.Equal(got, want) {
			t.Errorf("section names = %q, want %q", got, want)
		}
	}
	if n := len(ext.CoreRelos[1].Relos); n != 2 {
		t.Errorf("records of the empty-named CO-RE block = %d, want 2", n)
	}

	raw, err := ParseExtRaw(extBlob(binary.LittleEndian, extTestSubs(0)), spec)
	if err != nil {
		t.Fatalf("ParseExtRaw: %v", err)
	}
	if got := []string{raw.LineInfo[0].Section, raw.LineInfo[1].Section, raw.LineInfo[2].Section}; !slices.Equal(got, want) {
		t.Errorf("raw line section names = %q, want %q", got, want)
	}
}

// TestParseExtOtherByteOrder parses the same .BTF.ext in both byte orders,
// as btf_ext_parse reads either whatever the object's order: the decoded
// records are equal, and ParseExtRaw gives the other order's records in
// the host's order. In the other order a record larger than the minimum is
// EINVAL in each subsection, because libbpf can only byte-swap records of
// the known size; in the host's order it is taken.
func TestParseExtOtherByteOrder(t *testing.T) {
	spec := extTestSpec(t)
	native := extBlob(binary.NativeEndian, extTestSubs(0))
	other := extBlob(otherEndian, extTestSubs(0))

	want, err := ParseExt(native, spec)
	if err != nil {
		t.Fatalf("ParseExt in the host's order: %v", err)
	}
	got, err := ParseExt(other, spec)
	if err != nil {
		t.Fatalf("ParseExt in the other order: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("records in the other order = %+v, want %+v", got, want)
	}

	wantRaw, err := ParseExtRaw(native, spec)
	if err != nil {
		t.Fatalf("ParseExtRaw in the host's order: %v", err)
	}
	gotRaw, err := ParseExtRaw(other, spec)
	if err != nil {
		t.Fatalf("ParseExtRaw in the other order: %v", err)
	}
	if !reflect.DeepEqual(gotRaw, wantRaw) {
		t.Errorf("raw records in the other order = %+v, want %+v", gotRaw, wantRaw)
	}

	if _, err := ParseExt(extBlob(binary.NativeEndian, extTestSubs(4)), spec); err != nil {
		t.Errorf("larger records in the host's order: ParseExt = %v, want them taken", err)
	}
	for i, what := range []string{"function", "line", "CO-RE"} {
		subs := extTestSubs(0)
		subs[i].recSize += 4
		for j := range subs[i].secs {
			for k := range subs[i].secs[j].records {
				subs[i].secs[j].records[k] = append(subs[i].secs[j].records[k], 0)
			}
		}
		if _, err := ParseExt(extBlob(otherEndian, subs), spec); !errors.Is(err, syscall.EINVAL) {
			t.Errorf("larger %s records in the other order: ParseExt = %v, want EINVAL", what, err)
		}
	}
}

// TestVisitExtOtherByteOrder rewrites the type IDs and string offsets of a
// .BTF.ext in the other byte order in place: the data stays in its order,
// and parsing it again shows the new values.
func TestVisitExtOtherByteOrder(t *testing.T) {
	spec := extTestSpec(t)
	data := extBlob(otherEndian, extTestSubs(0))
	addTen := func(v *uint32) error { *v += 10; return nil }
	if err := visitExtTypeIDs(data, addTen); err != nil {
		t.Fatalf("visitExtTypeIDs: %v", err)
	}
	if otherEndian.Uint16(data) != extMagic {
		t.Fatal("the visit changed the byte order")
	}

	ext, err := ParseExt(data, spec)
	if err != nil {
		t.Fatalf("ParseExt: %v", err)
	}
	if id := ext.FuncInfos[0].Records[0].TypeID; id != 12 {
		t.Errorf("function record type ID = %d, want 12", id)
	}
	if id := ext.CoreRelos[0].Relos[0].TypeID; id != 12 {
		t.Errorf("CO-RE record type ID = %d, want 12", id)
	}
	if off := ext.LineInfos[0].Records[0].LineOff; off != 1 {
		t.Errorf("line record line offset = %d, want 1, untouched", off)
	}
}
