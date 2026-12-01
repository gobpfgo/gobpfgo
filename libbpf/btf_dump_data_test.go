// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"runtime"
	"strings"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	"golang.org/x/sys/unix"
)

// dumpDataFixture is the dump-data oracle output: the named option sets and
// the groups of cases, each over one BTF with one dumper.
type dumpDataFixture struct {
	Opts   []dumpDataOptsFixture `json:"opts"`
	Groups []dumpDataGroup       `json:"groups"`
}

type dumpDataOptsFixture struct {
	Name         string `json:"name"`
	IndentStrSet bool   `json:"indent_str_set"`
	IndentStr    string `json:"indent_str"`
	IndentLevel  int    `json:"indent_level"`
	Compact      bool   `json:"compact"`
	SkipNames    bool   `json:"skip_names"`
	EmitZeroes   bool   `json:"emit_zeroes"`
	EmitStrings  bool   `json:"emit_strings"`
}

type dumpDataGroup struct {
	Name  string         `json:"name"`
	BTF   string         `json:"btf"`
	Cases []dumpDataCase `json:"cases"`
}

// dumpDataCase is one btf_dump__dump_type_data call: the type, the data, the
// option set by name, libbpf's return value and its text. Arch names the
// machine of a case whose text depends on it.
type dumpDataCase struct {
	Name   string `json:"name"`
	TypeID uint32 `json:"type_id"`
	Data   string `json:"data"`
	Opts   string `json:"opts"`
	Arch   string `json:"arch"`
	Ret    int    `json:"ret"`
	Output string `json:"output"`
}

func (o dumpDataOptsFixture) opts() *BtfDumpTypeDataOpts {
	opts := &BtfDumpTypeDataOpts{
		IndentLevel: o.IndentLevel,
		Compact:     o.Compact,
		SkipNames:   o.SkipNames,
		EmitZeroes:  o.EmitZeroes,
		EmitStrings: o.EmitStrings,
	}
	if o.IndentStrSet {
		indent := o.IndentStr
		opts.IndentStr = &indent
	}
	return opts
}

// TestBtfDumpDumpTypeData replays every dump-data case with one dumper per
// group, as the oracle does, and compares the return value or errno and
// the exact text.
func TestBtfDumpDumpTypeData(t *testing.T) {
	var fixture dumpDataFixture
	readOracleJSON(t, "dump-data.json", &fixture)
	opts := make(map[string]*BtfDumpTypeDataOpts)
	for _, o := range fixture.Opts {
		opts[o.Name] = o.opts()
	}

	for _, group := range fixture.Groups {
		t.Run(group.Name, func(t *testing.T) {
			runDumpDataGroup(t, group, opts)
		})
	}
}

func runDumpDataGroup(t *testing.T, group dumpDataGroup, opts map[string]*BtfDumpTypeDataOpts) {
	t.Helper()

	table, err := BtfNew(mustDecodeHex(t, group.BTF))
	if err != nil {
		t.Fatalf("BtfNew: %v", err)
	}
	defer BtfFree(table)
	var out strings.Builder
	dump, err := BtfDumpNew(table, func(format string, args ...any) {
		fmt.Fprintf(&out, format, args...)
	}, nil)
	if err != nil {
		t.Fatalf("BtfDumpNew: %v", err)
	}
	defer BtfDumpFree(dump)

	for i, c := range group.Cases {
		caseOpts, ok := opts[c.Opts]
		if !ok {
			t.Fatalf("case %d %q: unknown option set %q", i, c.Name, c.Opts)
		}
		if c.Arch != "" && c.Arch != unameMachine() {
			continue
		}
		out.Reset()
		ret, err := BtfDumpDumpTypeData(dump, c.TypeID, mustDecodeHex(t, c.Data), caseOpts)
		if got := dumpDataRet(ret, err); got != c.Ret {
			t.Errorf("case %d %q (%s): returned %d, want %d", i, c.Name, c.Opts, got, c.Ret)
		}
		if got := out.String(); got != c.Output {
			t.Errorf("case %d %q (%s): text differs:\nwant %q\ngot  %q", i, c.Name, c.Opts, c.Output, got)
		}
	}
}

// dumpDataRet returns the result the C library would: the size, or the
// negative errno.
func dumpDataRet(ret int, err error) int {
	var e *Error
	if errors.As(err, &e) {
		return -int(e.Errno)
	}
	if err != nil {
		return math.MinInt
	}
	return ret
}

// unameMachine returns the uname machine name of the running architecture,
// as the oracle records it.
func unameMachine() string {
	switch runtime.GOARCH {
	case "amd64":
		return "x86_64"
	case "arm64":
		return "aarch64"
	}
	return runtime.GOARCH
}

// TestBtfDumpDumpTypeDataRefused checks the errnos that do not depend on the
// data: a nil or freed dumper and an id past the table.
func TestBtfDumpDumpTypeDataRefused(t *testing.T) {
	table, err := BtfParse("../testdata/progs/dump_data.bpf.o")
	if err != nil {
		t.Fatalf("BtfParse: %v", err)
	}
	defer BtfFree(table)
	dump, err := BtfDumpNew(table, func(string, ...any) {}, nil)
	if err != nil {
		t.Fatalf("BtfDumpNew: %v", err)
	}

	if _, err := BtfDumpDumpTypeData(nil, 1, nil, nil); !errors.Is(err, unix.EINVAL) {
		t.Errorf("nil dumper: %v, want EINVAL", err)
	}
	if _, err := BtfDumpDumpTypeData(dump, uint32(BtfTypeCnt(table)), nil, nil); !errors.Is(err, unix.ENOENT) {
		t.Errorf("id past the table: %v, want ENOENT", err)
	}
	BtfDumpFree(dump)
	if _, err := BtfDumpDumpTypeData(dump, 1, nil, nil); !errors.Is(err, unix.EINVAL) {
		t.Errorf("freed dumper: %v, want EINVAL", err)
	}
}

// TestBtfDumpBadReference dumps BTFs whose types refer past the table. A
// pointer to type 99, or a member whose pointer does, makes BtfNew fail with
// EINVAL, as the C library's btf__new does, so the dumper only meets one in
// a table built without parsing. A prototype whose return type is past the
// table parses, because libbpf does not check that reference. Every dumper
// call refuses each with EINVAL instead of following the reference.
func TestBtfDumpBadReference(t *testing.T) {
	strs, off := btfStrTab("s", "p")
	for _, tt := range []struct {
		name   string
		types  []btf.Type
		parses bool
	}{
		{"pointer", []btf.Type{{Kind: btf.KindVoid}, {ID: 1, Kind: btf.KindPtr, SizeOrType: 99}}, false},
		{"member", []btf.Type{
			{Kind: btf.KindVoid},
			{ID: 1, NameOff: off["s"], Kind: btf.KindStruct, SizeOrType: 8, Members: []btf.Member{{NameOff: off["p"], Type: 2}}},
			{ID: 2, Kind: btf.KindPtr, SizeOrType: 77},
		}, false},
		{"return", []btf.Type{{Kind: btf.KindVoid}, {ID: 1, Kind: btf.KindFuncProto, SizeOrType: 55}}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			spec := newTestSpec(t, tt.types, strs)
			table, err := BtfNew(spec.Raw())
			switch {
			case tt.parses && err != nil:
				t.Fatalf("BtfNew: %v", err)
			case !tt.parses && !errors.Is(err, unix.EINVAL):
				t.Fatalf("BtfNew = %v, want EINVAL", err)
			case !tt.parses:
				table = &Btf{spec: spec}
			}
			checkDumpRefused(t, table)
		})
	}
}

// TestBtfDumpPastTableReport requires the dumper to mark every reference it
// can and to report the last one past the table that it marks. The C library
// marks an array's index type before its element type, so of an array's two
// the element type is reported. A prototype's return type, which is checked
// but not marked, comes before its parameters.
func TestBtfDumpPastTableReport(t *testing.T) {
	strs, off := btfStrTab("s", "p", "q")
	for _, tt := range []struct {
		name  string
		types []btf.Type
		want  string
	}{
		{"two members", []btf.Type{
			{Kind: btf.KindVoid},
			{ID: 1, NameOff: off["s"], Kind: btf.KindStruct, SizeOrType: 8, Members: []btf.Member{
				{NameOff: off["p"], Type: 77},
				{NameOff: off["q"], Type: 88, Offset: 32},
			}},
		}, "type [1] refers to type [88] past the table"},
		{"array element and index", []btf.Type{
			{Kind: btf.KindVoid},
			{ID: 1, Kind: btf.KindArray, Array: &btf.Array{Type: 99, IndexType: 98, Nelems: 1}},
		}, "type [1] refers to type [99] past the table"},
		{"array index", []btf.Type{
			{Kind: btf.KindVoid},
			{ID: 1, Kind: btf.KindArray, Array: &btf.Array{Type: 0, IndexType: 98, Nelems: 1}},
		}, "type [1] refers to type [98] past the table"},
		{"prototype return", []btf.Type{
			{Kind: btf.KindVoid},
			{ID: 1, Kind: btf.KindFuncProto, SizeOrType: 55},
		}, "type [1] refers to type [55] past the table"},
		{"prototype return and parameter", []btf.Type{
			{Kind: btf.KindVoid},
			{ID: 1, Kind: btf.KindFuncProto, SizeOrType: 55, Params: []btf.Param{{NameOff: off["p"], Type: 66}}},
		}, "type [1] refers to type [66] past the table"},
		{"prototype parameter", []btf.Type{
			{Kind: btf.KindVoid},
			{ID: 1, Kind: btf.KindFuncProto, Params: []btf.Param{{NameOff: off["p"], Type: 66}}},
		}, "type [1] refers to type [66] past the table"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			table := &Btf{spec: newTestSpec(t, tt.types, strs)}
			dump, err := BtfDumpNew(table, func(string, ...any) {}, nil)
			if err != nil {
				t.Fatalf("BtfDumpNew: %v", err)
			}
			defer BtfDumpFree(dump)

			var dumpErr *Error
			err = BtfDumpDumpType(dump, 1)
			if !errors.As(err, &dumpErr) || dumpErr.Errno != unix.EINVAL || !strings.HasSuffix(dumpErr.Log, tt.want) {
				t.Fatalf("BtfDumpDumpType = %v, want EINVAL ending in %q", err, tt.want)
			}
		})
	}
}

// checkDumpRefused requires every dumper call on type 1 of table to fail
// with EINVAL and print nothing.
func checkDumpRefused(t *testing.T, table *Btf) {
	t.Helper()

	var out strings.Builder
	dump, err := BtfDumpNew(table, func(format string, args ...any) { fmt.Fprintf(&out, format, args...) }, nil)
	if err != nil {
		t.Fatalf("BtfDumpNew: %v", err)
	}
	defer BtfDumpFree(dump)

	if _, err := BtfDumpDumpTypeData(dump, 1, make([]byte, 8), nil); !errors.Is(err, unix.EINVAL) {
		t.Errorf("BtfDumpDumpTypeData: %v, want EINVAL", err)
	}
	if err := BtfDumpDumpType(dump, 1); !errors.Is(err, unix.EINVAL) {
		t.Errorf("BtfDumpDumpType: %v, want EINVAL", err)
	}
	if err := BtfDumpEmitTypeDecl(dump, 1, nil); !errors.Is(err, unix.EINVAL) {
		t.Errorf("BtfDumpEmitTypeDecl: %v, want EINVAL", err)
	}
	if out.Len() != 0 {
		t.Errorf("printed %q", out.String())
	}
}

// TestCIndentString checks the indent string as the C library's 32-byte
// buffer keeps it.
func TestCIndentString(t *testing.T) {
	long := strings.Repeat("ab", 20)
	cases := map[string]string{
		"":          "",
		"  ":        "  ",
		"a\x00b":    "a",
		long:        long[:31],
		long + "\n": long[:31],
	}
	for in, want := range cases {
		if got := cIndentString(in); got != want {
			t.Errorf("cIndentString(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestFormatLongDouble checks both 16-byte long double formats, whichever
// the running machine uses: the oracle covers only the machine it ran on.
func TestFormatLongDouble(t *testing.T) {
	cases := []struct {
		name   string
		x87    [16]byte
		binary [16]byte
		want   string
	}{
		{"1.5", x87Bytes(false, 16383, 0xc000000000000000), binary128Bytes(false, 16383, 1<<47, 0), "1.500000"},
		{"-2.5", x87Bytes(true, 16384, 0xa000000000000000), binary128Bytes(true, 16384, 1<<46, 0), "-2.500000"},
		{"-0", x87Bytes(true, 0, 0), binary128Bytes(true, 0, 0, 0), "-0.000000"},
		{"tie", x87Bytes(false, 16383-7, 1<<63), binary128Bytes(false, 16383-7, 0, 0), "0.007812"},
		{"inf", x87Bytes(false, 0x7fff, 1<<63), binary128Bytes(false, 0x7fff, 0, 0), "inf"},
		{"-nan", x87Bytes(true, 0x7fff, 3<<62), binary128Bytes(true, 0x7fff, 1<<47, 0), "-nan"},
	}
	for _, c := range cases {
		lo, hi := binary.LittleEndian.Uint64(c.x87[:8]), binary.LittleEndian.Uint64(c.x87[8:])
		if got := formatX87(lo, uint16(hi)); got != c.want {
			t.Errorf("x87 %s: %q, want %q", c.name, got, c.want)
		}
		lo, hi = binary.LittleEndian.Uint64(c.binary[:8]), binary.LittleEndian.Uint64(c.binary[8:])
		if got := formatBinary128(lo, hi); got != c.want {
			t.Errorf("binary128 %s: %q, want %q", c.name, got, c.want)
		}
	}
}

func x87Bytes(neg bool, exp uint16, mant uint64) [16]byte {
	var b [16]byte
	binary.LittleEndian.PutUint64(b[:8], mant)
	if neg {
		exp |= 0x8000
	}
	binary.LittleEndian.PutUint16(b[8:10], exp)
	return b
}

func binary128Bytes(neg bool, exp uint16, fracHi, fracLo uint64) [16]byte {
	var b [16]byte
	hi := uint64(exp)<<48 | fracHi
	if neg {
		hi |= 1 << 63
	}
	binary.LittleEndian.PutUint64(b[:8], fracLo)
	binary.LittleEndian.PutUint64(b[8:], hi)
	return b
}
