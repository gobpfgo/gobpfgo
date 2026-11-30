// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	objelf "github.com/gobpfgo/gobpfgo/internal/elf"
	"golang.org/x/sys/unix"
)

// locKindsBTF returns a little-endian BTF blob with every LOC kind: the int
// that is type 1, a LOC_PARAM, a LOC_PROTO of it, a prototype, the static
// FUNC f, which the linker keeps without an ELF symbol, and a LOCSEC with
// one site of f.
func locKindsBTF(t *testing.T) []byte {
	t.Helper()

	spec, err := btf.NewSpec(binary.LittleEndian, []btf.Type{
		{Kind: btf.KindVoid},
		{NameOff: 1, Kind: btf.KindInt, SizeOrType: 4, Int: &btf.Int{Encoding: 32}},
		{Kind: btf.KindLocParam, SizeOrType: 8, LocParam: &btf.LocParam{Flags: 0x8, Values: []uint32{5}}},
		{Kind: btf.KindLocProto, LocProto: []uint32{2}},
		{Kind: btf.KindFuncProto, SizeOrType: 1},
		{NameOff: 5, Kind: btf.KindFunc, Vlen: btf.FuncStatic, SizeOrType: 4},
		{NameOff: 7, Kind: btf.KindLocSec, LocSec: []btf.Loc{{Func: 5, LocProto: 3, Offset: 16}}},
	}, []byte("\x00int\x00f\x00inline.text\x00"))
	if err != nil {
		t.Fatalf("NewSpec: %v", err)
	}
	return spec.Raw()
}

// TestBtfDumpLocKinds dumps a BTF with the LOC kinds as libbpf's btf_dump
// does: they refer to no type it marks, order without a definition, so
// dumping one prints nothing, and their data is refused, as
// btf__resolve_size has no size for them.
func TestBtfDumpLocKinds(t *testing.T) {
	b, err := BtfNew(locKindsBTF(t))
	if err != nil {
		t.Fatalf("BtfNew: %v", err)
	}
	var out strings.Builder
	d, err := BtfDumpNew(b, func(format string, args ...any) { fmt.Fprintf(&out, format, args...) }, nil)
	if err != nil {
		t.Fatalf("BtfDumpNew: %v", err)
	}
	defer BtfDumpFree(d)

	for id := uint32(1); id < uint32(BtfTypeCnt(b)); id++ {
		if err := BtfDumpDumpType(d, id); err != nil {
			t.Errorf("BtfDumpDumpType(%d): %v", id, err)
		}
	}
	if out.Len() != 0 {
		t.Errorf("dump printed %q, want nothing", out.String())
	}
	for _, id := range []uint32{2, 3, 6} {
		if _, err := BtfDumpDumpTypeData(d, id, make([]byte, 16), nil); !errors.Is(err, unix.EINVAL) {
			t.Errorf("BtfDumpDumpTypeData(%d) = %v, want EINVAL", id, err)
		}
	}
}

// TestLinkerRefusesUnknownKind refuses an object whose BTF holds a type of
// a kind past BTF_KIND_MAX with EINVAL, as libbpf's linker_sanity_check_btf
// does: the type IDs in its raw payload could not be renumbered. The same
// object with the LOC kinds instead links, and the output keeps them with
// their type IDs renumbered.
func TestLinkerRefusesUnknownKind(t *testing.T) {
	unknown, err := btf.NewSpec(binary.LittleEndian, []btf.Type{
		{Kind: btf.KindVoid},
		{NameOff: 1, Kind: btf.KindInt, SizeOrType: 4, Int: &btf.Int{Encoding: 32}},
		{Kind: 23, Raw: []byte{1, 0, 0, 0}},
	}, []byte("\x00int\x00"))
	if err != nil {
		t.Fatalf("NewSpec: %v", err)
	}
	// The kind layout section, 24 entries with info_sz 4 for kind 23,
	// goes between the types and the strings.
	layout := make([]byte, 24*4)
	layout[23*4] = 4
	raw := unknown.Raw()
	typeEnd := 32 + binary.LittleEndian.Uint32(raw[12:])
	blob := append(append(bytes.Clone(raw[:typeEnd]), layout...), raw[typeEnd:]...)
	binary.LittleEndian.PutUint32(blob[16:], binary.LittleEndian.Uint32(raw[16:])+uint32(len(layout)))
	binary.LittleEndian.PutUint32(blob[24:], typeEnd-32)
	binary.LittleEndian.PutUint32(blob[28:], uint32(len(layout)))
	if _, err := BtfNew(blob); err != nil {
		t.Fatalf("BtfNew of the blob with a layout section: %v", err)
	}

	synth := func(btfData []byte) []byte {
		out := synthOutput([]byte{1, 2, 3, 4, 5, 6, 7, 8}, 8, 8, "bss")
		out.Sections = append(out.Sections, objelf.OutputSection{Name: ".BTF", Type: elf.SHT_PROGBITS, Addralign: 4, Data: btfData})
		return marshalSynth(t, out)
	}
	l, err := BpfLinkerNew(filepath.Join(t.TempDir(), "linked.bpf.o"), nil)
	if err != nil {
		t.Fatalf("BpfLinkerNew: %v", err)
	}
	defer BpfLinkerFree(l)
	err = BpfLinkerAddBuf(l, synth(blob), nil)
	var e *Error
	if !errors.As(err, &e) || e.Errno != unix.EINVAL || !strings.Contains(e.Log, "has unsupported kind 23") {
		t.Errorf("BpfLinkerAddBuf with kind 23 = %v, want EINVAL", err)
	}

	// The LOC kinds link, with the LOCSEC's type IDs and name carried to
	// the output.
	linked, err := objelf.Open(linkBufs(t, synth(locKindsBTF(t))))
	if err != nil {
		t.Fatalf("open the linked object: %v", err)
	}
	spec, err := btf.Parse(linked.BTF, linked.ByteOrder)
	if err != nil {
		t.Fatalf("parse the linked BTF: %v", err)
	}
	locsec := spec.Find("inline.text", btf.KindLocSec)
	if locsec == nil || len(locsec.LocSec) != 1 || locsec.LocSec[0].Offset != 16 {
		t.Fatalf("linked LOCSEC = %+v", locsec)
	}
	fn, proto := spec.Type(locsec.LocSec[0].Func), spec.Type(locsec.LocSec[0].LocProto)
	if fn == nil || fn.Kind != btf.KindFunc || fn.Name != "f" || proto == nil || proto.Kind != btf.KindLocProto {
		t.Fatalf("linked LOCSEC refers to %+v and %+v, want the FUNC f and a LOC_PROTO", fn, proto)
	}
	if param := spec.Type(proto.LocProto[0]); param == nil || param.Kind != btf.KindLocParam || param.LocParam.Values[0] != 5 {
		t.Errorf("linked LOC_PROTO refers to %+v, want the LOC_PARAM of register 5", param)
	}
}
