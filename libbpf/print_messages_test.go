// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"debug/elf"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	objelf "github.com/gobpfgo/gobpfgo/internal/elf"
	"github.com/gobpfgo/gobpfgo/internal/sys"
	"github.com/gobpfgo/gobpfgo/internal/usdt"
	"golang.org/x/sys/unix"
)

// The tests in this file trigger the messages libbpf prints where it warns
// and carries on, and check each one's level and text, which a scratch
// harness linked against the pinned libbpf printed for the same input. Like
// capturePrints, they replace the process-wide print function and must not
// run in parallel.

// warnMsg and infoMsg are the messages libbpf prints with text at its warn
// and info levels.
func warnMsg(text string) printedMsg { return printedMsg{LIBBPF_WARN, "libbpf: " + text} }
func infoMsg(text string) printedMsg { return printedMsg{LIBBPF_INFO, "libbpf: " + text} }

// checkPrints requires got to be want, in order.
func checkPrints(t *testing.T, got, want []printedMsg) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("printed\n%swant\n%s", formatPrints(got), formatPrints(want))
	}
}

// formatPrints lists msgs one per line, with their level.
func formatPrints(msgs []printedMsg) string {
	var b strings.Builder
	for _, m := range msgs {
		fmt.Fprintf(&b, "\t%d %q\n", m.Level, m.Msg)
	}
	return b.String()
}

// str appends name to the string table of b and returns its offset.
func (b *testBTF) str(name string) uint32 {
	off := uint32(len(b.strs))
	b.strs = append(append(b.strs, name...), 0)
	return off
}

// signedInt appends a signed integer type of size bytes named name.
func (b *testBTF) signedInt(name string, size uint32) uint32 {
	return b.add(name, btf.Type{Kind: btf.KindInt, SizeOrType: size, Int: &btf.Int{Encoding: btfIntSigned<<24 | size*8}})
}

// btfOf returns the BTF built in b, as BtfNew parses it.
func btfOf(t *testing.T, b *testBTF) *Btf {
	t.Helper()

	table, err := BtfNew(b.spec(t).Raw())
	if err != nil {
		t.Fatalf("BtfNew: %v", err)
	}
	return table
}

// dumpWithPrints runs fn with a dump of table and returns its output with
// the library's messages, each marked with its level, where they came.
func dumpWithPrints(t *testing.T, table *Btf, fn func(d *BtfDump)) string {
	t.Helper()

	var out strings.Builder
	d, err := BtfDumpNew(table, func(format string, args ...any) { fmt.Fprintf(&out, format, args...) }, nil)
	if err != nil {
		t.Fatalf("BtfDumpNew: %v", err)
	}
	defer BtfDumpFree(d)

	prev := LibbpfSetPrint(func(level LibbpfPrintLevel, msg string) {
		mark := "INFO"
		if level == LIBBPF_WARN {
			mark = "WARN"
		}
		fmt.Fprintf(&out, "[%s] %s", mark, msg)
	})
	//lint:ignore SA9010 the restore is the point of the call; its return
	// is the handler it replaced, which the caller does not want.
	defer LibbpfSetPrint(prev)
	fn(d)
	return out.String()
}

// TestPrintBtfDumpAnonLoop dumps an anonymous struct that reaches itself
// through a typedef of a pointer to it. The dump of the pointer fails its
// ordering with ELOOP, which leaves the pointer ordered and the struct in
// the middle of its ordering, so the dump of struct S, which holds the
// pointer, orders S without going past the pointer and then emits the
// anonymous struct, whose member leads back to it: libbpf warns about the
// loop and carries on.
func TestPrintBtfDumpAnonLoop(t *testing.T) {
	b := newTestBTF()
	// [1] struct { T m; }, [2] [1] *, [3] typedef [2] T, [4] struct S { [2] p; }.
	b.add("", btf.Type{Kind: btf.KindStruct, SizeOrType: 8, Members: []btf.Member{{NameOff: b.str("m"), Type: 3}}})
	b.ref("", btf.KindPtr, 1)
	b.ref("T", btf.KindTypedef, 2)
	b.add("S", btf.Type{Kind: btf.KindStruct, SizeOrType: 8, Members: []btf.Member{{NameOff: b.str("p"), Type: 2}}})

	got := dumpWithPrints(t, btfOf(t, b), func(d *BtfDump) {
		if err := BtfDumpDumpType(d, 2); !errors.Is(err, unix.ELOOP) {
			t.Errorf("dump of the pointer: %v, want ELOOP", err)
		}
		if err := BtfDumpDumpType(d, 4); err != nil {
			t.Errorf("dump of S: %v", err)
		}
	})
	want := "[WARN] libbpf: anonymous struct/union loop, id:[1]\n" +
		"typedef struct {\n\tT m;\n} *T;\n\n" +
		"struct S {\n\tstruct {\n\t\tT m;\n\t} *p;\n};\n\n"
	if got != want {
		t.Errorf("dump printed\n%q\nwant\n%q", got, want)
	}
}

// TestPrintBtfDumpDeclChain emits the declarations of a VAR and of a
// pointer to a FUNC, kinds a declarator cannot hold: the push of the chain
// and its emission both warn about the kind and the declaration is empty.
func TestPrintBtfDumpDeclChain(t *testing.T) {
	b := newTestBTF()
	// [1] int, [2] static var v of [1], [3] int (void), [4] static func f
	// of [3], [5] [4] *.
	intID := b.signedInt("int", 4)
	b.add("v", btf.Type{Kind: btf.KindVar, SizeOrType: intID, Var: &btf.Var{Linkage: btf.VarStatic}})
	proto := b.add("", btf.Type{Kind: btf.KindFuncProto, SizeOrType: intID})
	b.add("f", btf.Type{Kind: btf.KindFunc, Vlen: btf.FuncStatic, SizeOrType: proto})
	b.ref("", btf.KindPtr, 4)

	got := dumpWithPrints(t, btfOf(t, b), func(d *BtfDump) {
		for _, id := range []uint32{2, 5} {
			if err := BtfDumpEmitTypeDecl(d, id, &BtfDumpEmitTypeDeclOpts{FieldName: "x"}); err != nil {
				t.Errorf("BtfDumpEmitTypeDecl(%d): %v", id, err)
			}
		}
	})
	want := strings.Repeat("[WARN] libbpf: unexpected type in decl chain, kind:14, id:[2]\n", 2) +
		strings.Repeat("[WARN] libbpf: unexpected type in decl chain, kind:12, id:[4]\n", 2)
	if got != want {
		t.Errorf("declarations printed\n%q\nwant\n%q", got, want)
	}
}

// TestPrintBtfAlignOfKind dumps a struct whose member is a function
// prototype, which has no alignment: the struct's alignment, its packing
// check and the member's padding each warn, and the dump carries on.
func TestPrintBtfAlignOfKind(t *testing.T) {
	b := newTestBTF()
	// [1] int, [2] int (void), [3] struct S { [2] f; }.
	intID := b.signedInt("int", 4)
	proto := b.add("", btf.Type{Kind: btf.KindFuncProto, SizeOrType: intID})
	b.add("S", btf.Type{Kind: btf.KindStruct, SizeOrType: 8, Members: []btf.Member{{NameOff: b.str("f"), Type: proto}}})

	got := dumpWithPrints(t, btfOf(t, b), func(d *BtfDump) {
		if err := BtfDumpDumpType(d, 3); err != nil {
			t.Errorf("dump of S: %v", err)
		}
	})
	const warn = "[WARN] libbpf: unsupported BTF_KIND:13\n"
	want := warn + warn + "struct S {" + warn + "\n\tint f(void);\n\tlong: 64;\n};\n\n"
	if got != want {
		t.Errorf("dump printed\n%q\nwant\n%q", got, want)
	}
}

// TestPrintCoreTypesUnknownKind compares types that end in a FLOAT, a kind
// neither the CO-RE compatibility check nor the type match knows: each
// warns with the IDs past the modifiers and reports no match.
func TestPrintCoreTypesUnknownKind(t *testing.T) {
	b := newTestBTF()
	// [1] float, [2] const [1], [3] [1] (const float a).
	float := b.add("float", btf.Type{Kind: btf.KindFloat, SizeOrType: 4})
	constFloat := b.ref("", btf.KindConst, float)
	proto := b.add("", btf.Type{Kind: btf.KindFuncProto, SizeOrType: float, Params: []btf.Param{{NameOff: b.str("a"), Type: constFloat}}})
	spec := b.spec(t)

	for _, tc := range []struct {
		name  string
		check func(*btf.Spec, uint32, *btf.Spec, uint32) (bool, error)
		id    uint32
	}{
		{"compat float", btf.TypesAreCompat, float},
		{"compat const float", btf.TypesAreCompat, constFloat},
		{"compat proto", btf.TypesAreCompat, proto},
		{"match float", btf.TypesMatch, float},
		{"match proto", btf.TypesMatch, proto},
	} {
		var ok bool
		var err error
		msgs := capturePrints(t, func() { ok, err = tc.check(spec, tc.id, spec, tc.id) })
		if ok || err != nil {
			t.Errorf("%s: %v, %v, want false", tc.name, ok, err)
		}
		checkPrints(t, msgs, []printedMsg{warnMsg("unexpected kind float relocated, local [1], target [1]\n")})
	}
}

// TestPrintCorePoisonedAccess relocates a 4-byte load of a signed int field
// that is a signed long in the target: the load cannot be resized, so the
// patch warns and poisons the instruction instead of failing.
func TestPrintCorePoisonedAccess(t *testing.T) {
	local := newTestBTF()
	// [1] int, [2] struct s { int x; }; the target has a long x.
	local.signedInt("int", 4)
	local.add("s", btf.Type{Kind: btf.KindStruct, SizeOrType: 4, Members: []btf.Member{{NameOff: local.str("x"), Type: 1}}})
	access := local.str("0:0")
	target := newTestBTF()
	target.signedInt("long", 8)
	target.add("s", btf.Type{Kind: btf.KindStruct, SizeOrType: 8, Members: []btf.Member{{NameOff: target.str("x"), Type: 1}}})

	relo := btf.CoreRelo{TypeID: 2, AccessStrOff: access, Kind: btf.CoreFieldByteOffset}
	res, err := local.spec(t).CalcCoreRelo(relo, target.spec(t), 2)
	if err != nil {
		t.Fatalf("CalcCoreRelo: %v", err)
	}
	insn := make([]byte, bpfInsnLength)
	encodeBpfInsn(insn, bpfInsn{Code: bpfLDX | bpfMem | bpfSizeW, Src: 1})

	msgs := capturePrints(t, func() { err = patchCoreInsn("handle_ldx", insn, 3, 2, res) })
	if err != nil {
		t.Fatalf("patchCoreInsn: %v", err)
	}
	checkPrints(t, msgs, []printedMsg{warnMsg("prog 'handle_ldx': relo #2: insn #3 (LDX/ST/STX) accesses field incorrectly. " +
		"Make sure you are accessing pointers, unsigned integers, or fields of matching type and size.\n")})
	if got, want := decodeBpfInsn(insn), (bpfInsn{Code: bpfJMP | bpfCall, Imm: bpfPoisonImm}); got != want {
		t.Errorf("patched instruction %+v, want the poison call %+v", got, want)
	}
}

// TestPrintCoreALUOutOfRange checks that a 64-bit add whose new value is
// outside int32 warns with the value and poisons the instruction, like libbpf.
func TestPrintCoreALUOutOfRange(t *testing.T) {
	b := make([]byte, bpfInsnLength)
	encodeBpfInsn(b, bpfInsn{Code: bpfALU64 | bpfADD | bpfSourceK})

	msgs := capturePrints(t, func() {
		res := &btf.CoreReloResult{NewVal: uint64(math.MaxUint32) + 1}
		if err := patchCoreInsn("handle_alu", b, 0, 1, res); err != nil {
			t.Fatalf("patchCoreInsn: %v", err)
		}
	})
	checkPrints(t, msgs, []printedMsg{warnMsg("prog 'handle_alu': relo #1: insn #0 (ALU/ALU64) value out of range: 0x100000000\n")})
	if got, want := decodeBpfInsn(b), (bpfInsn{Code: bpfJMP | bpfCall, Imm: bpfPoisonImm}); got != want {
		t.Errorf("patched instruction %+v, want the poison call %+v", got, want)
	}
}

// TestPrintUsdtRealpath looks for a library that does not exist in the
// process's mappings: its path cannot be resolved, so it is used as it is,
// with libbpf's warning, and no mapping has it.
func TestPrintUsdtRealpath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.so")

	var err error
	msgs := capturePrints(t, func() { _, err = usdt.ProcessSegments(os.Getpid(), path) })
	if !errors.Is(err, usdt.ErrNoSegment) {
		t.Errorf("ProcessSegments: %v, want ErrNoSegment", err)
	}
	checkPrints(t, msgs, []printedMsg{warnMsg(fmt.Sprintf("usdt: failed to get absolute path of '%s' (err -ENOENT), using path as is...\n", path))})
}

// bpfRefusedErrno returns the errno the kernel refuses this process's
// BPF_MAP_CREATE with, and skips the test when the process may create maps.
func bpfRefusedErrno(t *testing.T) unix.Errno {
	t.Helper()

	attr := &sys.MapCreateAttr{MapType: uint32(BPF_MAP_TYPE_ARRAY), KeySize: 4, ValueSize: 4, MaxEntries: 1}
	fd, err := sys.MapCreate(attr, nil)
	if err == nil {
		unix.Close(fd)
		t.Skip("this process may use bpf(), so the feature probes do not fail")
	}
	return errnoFromError(err)
}

// TestPrintFeatureDetectionFailed probes, in a process the kernel does not
// let use bpf(), the features whose probes fail instead of deciding: each
// warns about the map it cannot create, if it creates one, and then that the
// detection failed, and the feature is missing. The features are copies, so
// the process's results are not touched.
func TestPrintFeatureDetectionFailed(t *testing.T) {
	errstr := libbpfErrstr(bpfRefusedErrno(t))

	for _, tc := range []struct {
		feat     *kernelFeature
		probeMsg string
	}{
		{&featPercpuData, "Error in probe_kern_percpu_data(): " + errstr + ". Couldn't create simple percpu_array map.\n"},
		{&featFdArrayCnt, "Error in probe_kern_fd_array_cnt(): " + errstr + ". Couldn't create simple array map.\n"},
		{&featLdimm64FullRangeOff, "Error in probe_ldimm64_full_range_off(): " + errstr + ". Couldn't create simple array map.\n"},
		{&featUprobeMultiLink, ""},
	} {
		feat := &kernelFeature{desc: tc.feat.desc, probe: tc.feat.probe}
		var ok bool
		msgs := capturePrints(t, func() { ok = feat.supported() })
		if ok {
			t.Errorf("%s: supported", feat.desc)
		}
		var want []printedMsg
		if tc.probeMsg != "" {
			want = append(want, warnMsg(tc.probeMsg))
		}
		want = append(want, warnMsg(fmt.Sprintf("Detection of kernel %s support failed: %s\n", feat.desc, errstr)))
		checkPrints(t, msgs, want)
	}
}

// TestPrintStructOpsZeroMember builds the kernel value of cases_ok against
// the stand-in kernel, which lacks two of its members that the value leaves
// zero: each is skipped with libbpf's info message.
func TestPrintStructOpsZeroMember(t *testing.T) {
	obj := structOpsCasesObject(t, "cases_ok")
	var err error
	msgs := capturePrints(t, func() { err = initKernStructOpsMaps(obj) })
	if err != nil {
		t.Fatalf("initKernStructOpsMaps: %v", err)
	}
	checkPrints(t, msgs, []printedMsg{
		infoMsg("struct_ops cases_ok: member gobpfgo_extra not found in kernel, skipping it as it's set to zero\n"),
		infoMsg("struct_ops cases_ok: member gobpfgo_cb not found in kernel, skipping it as it's set to zero\n"),
	})
}

// TestPrintKcfgTruncated resolves the kconfig oracle's str-truncated case:
// the string is longer than the 8-byte array, so it is cut with libbpf's
// warning.
func TestPrintKcfgTruncated(t *testing.T) {
	data, err := os.ReadFile("../testdata/oracle/kconfig.json")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	var f kconfigFixture
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatalf("parse fixture: %v", err)
	}
	var kconfig string
	for _, c := range f.Cases {
		if c.Name == "str-truncated" {
			kconfig = c.Kconfig + f.Base
		}
	}
	if kconfig == "" {
		t.Fatal("no str-truncated case")
	}

	obj := openKconfig(t, kconfigTypesObject, &kconfig)
	msgs := capturePrints(t, func() { err = resolveExterns(obj) })
	if err != nil {
		t.Fatalf("resolveExterns: %v", err)
	}
	checkPrints(t, msgs, []printedMsg{warnMsg("extern (kcfg) 'CONFIG_GOBPFGO_STR': long string '\"0123456789\"' of (10 bytes) truncated to 7 bytes\n")})
}

// TestPrintElfSkippedSections opens objects with a section of each kind the
// open skips: arena_named.bpf.o's .arena data section, which only
// .addr_space.1 would be, kprobe.bpf.o with its address-significance table
// retyped SHT_NOTE, and kprobe.bpf.o with its program's relocations
// retargeted to the license section. Each open succeeds with libbpf's one
// info message.
func TestPrintElfSkippedSections(t *testing.T) {
	kprobe, err := os.ReadFile(progsDir + "/kprobe.bpf.o")
	if err != nil {
		t.Fatalf("read kprobe.bpf.o: %v", err)
	}
	arena, err := os.ReadFile(progsDir + "/arena_named.bpf.o")
	if err != nil {
		t.Fatalf("read arena_named.bpf.o: %v", err)
	}
	e, err := objelf.OpenBytes(kprobe)
	if err != nil {
		t.Fatalf("parse kprobe.bpf.o: %v", err)
	}
	license := elfSectionIndex(t, e, "license")
	note, noteIdx := withSectionType(t, kprobe, ".llvm_addrsig", elf.SHT_NOTE)
	rel, relIdx := withSectionInfo(t, kprobe, ".relkprobe/do_sys_openat2", uint32(license))

	for _, tc := range []struct {
		name string
		data []byte
		want string
	}{
		{"unrecognized data", arena, "elf: skipping unrecognized data section(3) .arena\n"},
		{"other type", note, fmt.Sprintf("elf: skipping section(%d) .llvm_addrsig (size 3)\n", noteIdx)},
		{"relocations", rel, fmt.Sprintf("elf: skipping relo section(%d) .relkprobe/do_sys_openat2 for section(%d) license\n", relIdx, license)},
	} {
		var obj *BpfObject
		msgs := capturePrints(t, func() { obj, err = BpfObjectOpenMem(tc.data, nil) })
		if err != nil {
			t.Errorf("%s: open: %v", tc.name, err)
			continue
		}
		BpfObjectClose(obj)
		checkPrints(t, msgs, []printedMsg{infoMsg(tc.want)})
	}
}

// TestPrintElfSkipsStopAtRefusal opens kprobe.bpf.o with its
// address-significance table retyped SHT_NOTE, which the open skips, after a
// relocation section whose entries are 24 bytes: libbpf refuses the object
// at the relocation section, before it reaches the table, so nothing is
// printed.
func TestPrintElfSkipsStopAtRefusal(t *testing.T) {
	kprobe, err := os.ReadFile(progsDir + "/kprobe.bpf.o")
	if err != nil {
		t.Fatalf("read kprobe.bpf.o: %v", err)
	}
	note, _ := withSectionType(t, kprobe, ".llvm_addrsig", elf.SHT_NOTE)
	refused, _ := withSectionHeaderWord(t, note, ".relkprobe/do_sys_openat2", shEntsizeOff, 24)

	var obj *BpfObject
	msgs := capturePrints(t, func() { obj, _ = BpfObjectOpenMem(refused, nil) })
	if obj != nil {
		BpfObjectClose(obj)
	}
	checkPrints(t, msgs, nil)
}

// TestPrintMissingMainFuncLineInfo relocates subprog.bpf.o without the
// function records, and then without the line records, of the
// kprobe/do_sys_openat2 section: each of its two main programs warns that
// it skips that kind of record, and no subprogram fails for lacking them.
func TestPrintMissingMainFuncLineInfo(t *testing.T) {
	obj := openSubprogObject(t, "subprog.bpf.o")
	ext := objectExt(t, obj)
	const section = "kprobe/do_sys_openat2"

	noFuncs := *ext
	noFuncs.FuncInfos = slices.DeleteFunc(slices.Clone(ext.FuncInfos), func(s btf.FuncInfoSection) bool { return s.Section == section })
	noLines := *ext
	noLines.LineInfos = slices.DeleteFunc(slices.Clone(ext.LineInfos), func(s btf.LineInfoSection) bool { return s.Section == section })

	for _, tc := range []struct {
		ext  *btf.ExtSpec
		kind string
	}{
		{&noFuncs, "function info for the main program, skipping all of .BTF.ext func info"},
		{&noLines, "line info for the main program, skipping all of .BTF.ext line info"},
	} {
		var err error
		msgs := capturePrints(t, func() { _, err = relocateWithoutKernel(t, obj, tc.ext) })
		if err != nil {
			t.Fatalf("relocate: %v", err)
		}
		var want []printedMsg
		for _, prog := range []string{"handle_subprog", "handle_subprog_shared"} {
			want = append(want, warnMsg(fmt.Sprintf("prog '%s': missing .BTF.ext %s.\n", prog, tc.kind)))
		}
		checkPrints(t, msgs, want)
	}
}

// TestPrintPerfBufferMunmap frees a CPU buffer whose ring is not a mapping
// the process made, so releasing it fails: the free warns and carries on.
// The buffer has no perf event, so the disable and close fail quietly.
func TestPrintPerfBufferMunmap(t *testing.T) {
	cpuBuf := &perfBufferCPUBuf{base: make([]byte, os.Getpagesize()), fd: -1, cpu: 3}
	msgs := capturePrints(t, func() { freePerfBufferCPUBuf(cpuBuf) })
	checkPrints(t, msgs, []printedMsg{warnMsg("failed to munmap cpu_buf #3\n")})
	if cpuBuf.base != nil {
		t.Error("the free kept the ring")
	}
}
