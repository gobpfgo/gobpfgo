// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// loadStrategyObject is the fixture whose XDP programs cover the load
// strategies a section prefix gives.
const loadStrategyObject = "load_strategy.bpf.o"

// TestProgSectionOf checks the prefix rule: a leading '?' or '!' is cut and
// gives the DISABLED or MANUAL load strategy, only the first byte counts,
// and the rest of the name is what the SEC table is matched against.
func TestProgSectionOf(t *testing.T) {
	tests := []struct {
		elfName  string
		name     string
		strategy BpfProgLoadStrategy
		def      string
	}{
		{"xdp", "xdp", BPF_PROG_LOAD_STRATEGY_AUTO, "xdp"},
		{"?xdp", "xdp", BPF_PROG_LOAD_STRATEGY_DISABLED, "xdp"},
		{"!xdp", "xdp", BPF_PROG_LOAD_STRATEGY_MANUAL, "xdp"},
		{"?kprobe/do_sys_openat2", "kprobe/do_sys_openat2", BPF_PROG_LOAD_STRATEGY_DISABLED, "kprobe+"},
		{"!fentry.s/f", "fentry.s/f", BPF_PROG_LOAD_STRATEGY_MANUAL, "fentry.s+"},
		{"??xdp", "?xdp", BPF_PROG_LOAD_STRATEGY_DISABLED, ""},
		{"!?xdp", "?xdp", BPF_PROG_LOAD_STRATEGY_MANUAL, ""},
		{"?", "", BPF_PROG_LOAD_STRATEGY_DISABLED, ""},
		{"x?dp", "x?dp", BPF_PROG_LOAD_STRATEGY_AUTO, ""},
		{".text", ".text", BPF_PROG_LOAD_STRATEGY_AUTO, ""},
	}
	for _, tt := range tests {
		s := progSectionOf(tt.elfName)
		def := ""
		if d, ok := findSecDef(s.name); ok {
			def = d.sec
		}
		if s.name != tt.name || s.strategy != tt.strategy || def != tt.def {
			t.Errorf("%q: name %q, strategy %d, definition %q; want %q, %d, %q",
				tt.elfName, s.name, s.strategy, def, tt.name, tt.strategy, tt.def)
		}
	}
}

// TestOpenLoadStrategy checks what the open gives each program of
// load_strategy.bpf.o: the stripped section name, the load strategy of the
// prefix and the type of the rest of the name.
func TestOpenLoadStrategy(t *testing.T) {
	obj := openProg(t, loadStrategyObject)
	tests := []struct {
		prog     string
		section  string
		strategy BpfProgLoadStrategy
		progType BpfProgType
	}{
		{"xdp_auto", "xdp", BPF_PROG_LOAD_STRATEGY_AUTO, BPF_PROG_TYPE_XDP},
		{"xdp_disabled", "xdp", BPF_PROG_LOAD_STRATEGY_DISABLED, BPF_PROG_TYPE_XDP},
		{"xdp_rejected", "xdp", BPF_PROG_LOAD_STRATEGY_DISABLED, BPF_PROG_TYPE_XDP},
		{"tp_manual", "tp/syscalls/sys_enter_getppid", BPF_PROG_LOAD_STRATEGY_MANUAL, BPF_PROG_TYPE_TRACEPOINT},
		{"xdp_untyped", "gobpfgo_untyped", BPF_PROG_LOAD_STRATEGY_DISABLED, BPF_PROG_TYPE_UNSPEC},
	}
	for _, tt := range tests {
		p := findProgram(t, obj, tt.prog)
		if BpfProgramSectionName(p) != tt.section || BpfProgramLoadStrategy(p) != tt.strategy ||
			BpfProgramTypeOf(p) != tt.progType || BpfProgramAutoload(p) != (tt.strategy == BPF_PROG_LOAD_STRATEGY_AUTO) {
			t.Errorf("%s: section %q, strategy %d, type %d, autoload %v; want %q, %d, %d",
				tt.prog, BpfProgramSectionName(p), BpfProgramLoadStrategy(p), BpfProgramTypeOf(p),
				BpfProgramAutoload(p), tt.section, tt.strategy, tt.progType)
		}
	}
}

// TestOpenManualStructOps checks that the open refuses an object with a
// MANUAL struct_ops program with libbpf's errno and message, while a
// DISABLED one opens.
func TestOpenManualStructOps(t *testing.T) {
	f := loadSecFixtureFile(t, "sec-manual-struct-ops.json")
	_, err := BpfObjectOpenFile(progsDir+"/"+f.Object, nil)
	var e *Error
	if !errors.As(err, &e) || e.Op != "bpf_object__open" || int32(e.Errno) != f.OpenErrno {
		t.Fatalf("open error = %#v, want bpf_object__open and errno %d", err, f.OpenErrno)
	}
	if want := "prog 'sec_struct_ops_manual': struct_ops programs do not support manual loading"; e.Log != want {
		t.Errorf("log = %q, want %q", e.Log, want)
	}

	p := findProgram(t, openProg(t, "sec_def.bpf.o"), "sec_struct_ops_disabled_target")
	if BpfProgramTypeOf(p) != BPF_PROG_TYPE_STRUCT_OPS || BpfProgramLoadStrategy(p) != BPF_PROG_LOAD_STRATEGY_DISABLED {
		t.Errorf("disabled struct_ops program: type %d, strategy %d", BpfProgramTypeOf(p), BpfProgramLoadStrategy(p))
	}
}

// TestProgramSetters changes every setter's field on an opened object and
// reads it back through the getters.
func TestProgramSetters(t *testing.T) {
	obj := openProg(t, loadStrategyObject)
	p := findProgram(t, obj, "xdp_disabled")

	mustSucceed(t, "SetAutoload(true)", BpfProgramSetAutoload(p, true))
	if !BpfProgramAutoload(p) || BpfProgramLoadStrategy(p) != BPF_PROG_LOAD_STRATEGY_AUTO {
		t.Errorf("after SetAutoload(true): autoload %v, strategy %d", BpfProgramAutoload(p), BpfProgramLoadStrategy(p))
	}
	mustSucceed(t, "SetLoadStrategy(MANUAL)", BpfProgramSetLoadStrategy(p, BPF_PROG_LOAD_STRATEGY_MANUAL))
	if BpfProgramAutoload(p) || BpfProgramLoadStrategy(p) != BPF_PROG_LOAD_STRATEGY_MANUAL {
		t.Errorf("after SetLoadStrategy(MANUAL): autoload %v, strategy %d", BpfProgramAutoload(p), BpfProgramLoadStrategy(p))
	}
	checkProgramError(t, BpfProgramSetLoadStrategy(p, 3), "bpf_program__set_load_strategy", unix.EINVAL)
	mustSucceed(t, "SetAutoload(false)", BpfProgramSetAutoload(p, false))
	if BpfProgramAutoload(p) || BpfProgramLoadStrategy(p) != BPF_PROG_LOAD_STRATEGY_DISABLED {
		t.Errorf("after SetAutoload(false): autoload %v, strategy %d", BpfProgramAutoload(p), BpfProgramLoadStrategy(p))
	}

	mustSucceed(t, "SetExpectedAttachType", BpfProgramSetExpectedAttachType(p, BPF_XDP_DEVMAP))
	if got := BpfProgramExpectedAttachType(p); got != BPF_XDP_DEVMAP {
		t.Errorf("expected attach type = %d, want %d", got, BPF_XDP_DEVMAP)
	}
	mustSucceed(t, "SetFlags", BpfProgramSetFlags(p, BPF_F_XDP_HAS_FRAGS))
	mustSucceed(t, "AddFlags", BpfProgramAddFlags(p, BPF_F_SLEEPABLE))
	if got := BpfProgramFlags(p); got != BPF_F_XDP_HAS_FRAGS|BPF_F_SLEEPABLE {
		t.Errorf("flags = %#x, want %#x", got, BPF_F_XDP_HAS_FRAGS|BPF_F_SLEEPABLE)
	}
	mustSucceed(t, "ClearFlags", BpfProgramClearFlags(p, BPF_F_XDP_HAS_FRAGS))
	if got := BpfProgramFlags(p); got != BPF_F_SLEEPABLE {
		t.Errorf("flags = %#x, want %#x", got, BPF_F_SLEEPABLE)
	}
}

// TestBpfProgramSetType checks that the same type keeps the section's
// definition, and that a new type drops it, leaving the section name,
// expected attach type and flags. Without the definition the automatic
// attach returns EOPNOTSUPP and the load no longer looks up the attach
// target the section names.
func TestBpfProgramSetType(t *testing.T) {
	obj := openProg(t, "sec_def.bpf.o")
	p := findProgram(t, obj, "sec_fentry")
	if err := prepareProgLoad(p); !errors.Is(err, unix.EINVAL) {
		t.Fatalf("prepare bare fentry: %v, want EINVAL for the missing target", err)
	}

	mustSucceed(t, "SetType(same)", BpfProgramSetType(p, BPF_PROG_TYPE_TRACING))
	if p.secDef == nil || p.secDef.sec != "fentry+" {
		t.Fatalf("definition after setting the same type = %+v, want fentry+", p.secDef)
	}

	mustSucceed(t, "SetType(EXT)", BpfProgramSetType(p, BPF_PROG_TYPE_EXT))
	if p.secDef != nil || BpfProgramTypeOf(p) != BPF_PROG_TYPE_EXT || BpfProgramSectionName(p) != "fentry" ||
		BpfProgramExpectedAttachType(p) != BPF_TRACE_FENTRY {
		t.Fatalf("after SetType(EXT): definition %+v, type %d, section %q, attach type %d",
			p.secDef, BpfProgramTypeOf(p), BpfProgramSectionName(p), BpfProgramExpectedAttachType(p))
	}
	if err := prepareProgLoad(p); err != nil {
		t.Errorf("prepare after SetType: %v, want no target lookup", err)
	}

	fake := fakeLoadedProgram()
	setSection(fake, "kprobe/")
	link, err := BpfProgramAttach(fake)
	checkAttachError(t, link, err, "bpf_program__attach", unix.EINVAL)
	mustSucceed(t, "SetType(TRACEPOINT)", BpfProgramSetType(fake, BPF_PROG_TYPE_TRACEPOINT))
	link, err = BpfProgramAttach(fake)
	checkAttachError(t, link, err, "bpf_program__attach", unix.EOPNOTSUPP)
	if BpfProgramSectionName(fake) != "kprobe/" {
		t.Errorf("section after SetType = %q, want kprobe/", BpfProgramSectionName(fake))
	}
}

// TestBpfProgramAttachUnloadedWithoutDefinition checks that the automatic
// attach of a program without a section definition is EOPNOTSUPP even
// before a load, as libbpf checks the definition before the descriptor,
// while an unloaded kprobe program is EINVAL.
func TestBpfProgramAttachUnloadedWithoutDefinition(t *testing.T) {
	p := findProgram(t, openProg(t, loadStrategyObject), "xdp_untyped")
	link, err := BpfProgramAttach(p)
	checkAttachError(t, link, err, "bpf_program__attach", unix.EOPNOTSUPP)
	link, err = BpfProgramAttach(findProgram(t, openProg(t, "sec_def.bpf.o"), "sec_kprobe_target"))
	checkAttachError(t, link, err, "bpf_program__attach", unix.EINVAL)
}

// programSetters calls every setter on p with a valid value.
var programSetters = []struct {
	op   string
	busy unix.Errno
	set  func(p *BpfProgram) error
}{
	{"bpf_program__set_autoload", unix.EINVAL, func(p *BpfProgram) error { return BpfProgramSetAutoload(p, true) }},
	{"bpf_program__set_load_strategy", unix.EINVAL, func(p *BpfProgram) error {
		return BpfProgramSetLoadStrategy(p, BPF_PROG_LOAD_STRATEGY_MANUAL)
	}},
	{"bpf_program__set_type", unix.EBUSY, func(p *BpfProgram) error { return BpfProgramSetType(p, BPF_PROG_TYPE_SOCKET_FILTER) }},
	{"bpf_program__set_expected_attach_type", unix.EBUSY, func(p *BpfProgram) error {
		return BpfProgramSetExpectedAttachType(p, BPF_XDP_CPUMAP)
	}},
	{"bpf_program__set_flags", unix.EBUSY, func(p *BpfProgram) error { return BpfProgramSetFlags(p, BPF_F_SLEEPABLE) }},
	{"bpf_program__set_flags", unix.EBUSY, func(p *BpfProgram) error { return BpfProgramAddFlags(p, BPF_F_SLEEPABLE) }},
	{"bpf_program__set_flags", unix.EBUSY, func(p *BpfProgram) error { return BpfProgramClearFlags(p, BPF_F_SLEEPABLE) }},
}

// TestProgramSettersNil checks that every setter refuses a nil program with
// EINVAL and that the getters return zero values for it.
func TestProgramSettersNil(t *testing.T) {
	for _, s := range programSetters {
		checkProgramError(t, s.set(nil), s.op, unix.EINVAL)
	}
	if BpfProgramAutoload(nil) || BpfProgramLoadStrategy(nil) != BPF_PROG_LOAD_STRATEGY_DISABLED || BpfProgramFlags(nil) != 0 {
		t.Error("getters of a nil program are not zero")
	}
}

// TestProgramSettersAfterLoad checks that once BpfObjectLoad ran, whether
// it succeeded or not, the load strategy setters return EINVAL and the
// others EBUSY, and nothing changes. Without privileges the load fails;
// as root it succeeds; the setters behave the same either way.
func TestProgramSettersAfterLoad(t *testing.T) {
	obj := openProg(t, loadStrategyObject)
	p := findProgram(t, obj, "xdp_auto")
	_ = BpfObjectLoad(obj)

	for _, s := range programSetters {
		checkProgramError(t, s.set(p), s.op, s.busy)
	}
	if BpfProgramLoadStrategy(p) != BPF_PROG_LOAD_STRATEGY_AUTO || BpfProgramTypeOf(p) != BPF_PROG_TYPE_XDP ||
		BpfProgramExpectedAttachType(p) != BPF_XDP || BpfProgramFlags(p) != 0 || p.secDef == nil {
		t.Errorf("a refused setter changed the program: %+v", p)
	}
}

// TestProgramSettersClosedObject checks that every setter refuses a program
// of a closed object with EINVAL.
func TestProgramSettersClosedObject(t *testing.T) {
	obj, err := BpfObjectOpenFile(progsDir+"/"+loadStrategyObject, nil)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	p := findProgram(t, obj, "xdp_auto")
	BpfObjectClose(obj)

	for _, s := range programSetters {
		checkProgramError(t, s.set(p), s.op, unix.EINVAL)
	}
}

// TestSetLoadStrategySubprog checks that a subprogram takes no load
// strategy, as in libbpf: every strategy and both autoload values fail with
// EINVAL and leave it as it was.
func TestSetLoadStrategySubprog(t *testing.T) {
	obj := openSubprogObject(t, "subprog.bpf.o")
	i := slices.IndexFunc(obj.programs, func(p *BpfProgram) bool { return progIsSubprog(obj, p) })
	if i < 0 {
		t.Fatal("subprog.bpf.o has no subprogram")
	}
	sub := obj.programs[i]

	before := BpfProgramLoadStrategy(sub)
	for _, s := range []BpfProgLoadStrategy{BPF_PROG_LOAD_STRATEGY_DISABLED, BPF_PROG_LOAD_STRATEGY_AUTO, BPF_PROG_LOAD_STRATEGY_MANUAL} {
		checkProgramError(t, BpfProgramSetLoadStrategy(sub, s), "bpf_program__set_load_strategy", unix.EINVAL)
	}
	for _, autoload := range []bool{false, true} {
		checkProgramError(t, BpfProgramSetAutoload(sub, autoload), "bpf_program__set_autoload", unix.EINVAL)
	}
	if got := BpfProgramLoadStrategy(sub); got != before {
		t.Errorf("load strategy after the refusals = %d, want %d", got, before)
	}
}

// TestRelocateObjectSkipsDisabled relocates load_strategy.bpf.o and checks
// that only the programs that are not DISABLED get code, the MANUAL one
// among them, and that the DISABLED ones keep their own function.
func TestRelocateObjectSkipsDisabled(t *testing.T) {
	obj := openProg(t, loadStrategyObject)
	rel, err := relocateWithTargets(t, obj, objectExt(t, obj), nil, argCtxTagSupported)
	if err != nil {
		t.Fatalf("relocate: %v", err)
	}

	var coded []string
	for _, code := range rel.codes {
		coded = append(coded, code.prog.name)
	}
	if want := []string{"xdp_auto", "tp_manual"}; !slices.Equal(coded, want) {
		t.Fatalf("relocated programs %v, want %v", coded, want)
	}
	for _, name := range []string{"xdp_disabled", "xdp_rejected", "xdp_untyped"} {
		p := findProgram(t, obj, name)
		if insns, ok := rel.ownInsns[p]; !ok || !bytes.Equal(insns, p.insns) {
			t.Errorf("%s: own instructions %x (%v), want %x", name, insns, ok, p.insns)
		}
	}
}

// TestRelocateDisabledMarksSubprogAddr disables the program of
// subprog_callback.bpf.o, which loads the address of its bpf_loop callback,
// and checks that it gets no code and that its own instructions differ
// from the object file only in that load, marked BPF_PSEUDO_FUNC, as libbpf
// marks every program's subprogram address loads.
func TestRelocateDisabledMarksSubprogAddr(t *testing.T) {
	obj := openSubprogObject(t, "subprog_callback.bpf.o")
	p := findProgram(t, obj, "handle_callback")
	mustSucceed(t, "SetAutoload(false)", BpfProgramSetAutoload(p, false))

	rel, err := relocateWithTargets(t, obj, objectExt(t, obj), nil, argCtxTagSupported)
	if err != nil {
		t.Fatalf("relocate: %v", err)
	}
	if len(rel.codes) != 0 {
		t.Fatalf("%d programs relocated, want none", len(rel.codes))
	}
	own := rel.ownInsns[p]
	if len(own) != len(p.insns) {
		t.Fatalf("own instructions are %d bytes, want %d", len(own), len(p.insns))
	}
	marked := 0
	for off := 0; off < len(own); off += bpfInsnLength {
		got, orig := decodeBpfInsn(own[off:]), decodeBpfInsn(p.insns[off:])
		if got == orig {
			continue
		}
		orig.Src = bpfPseudoFunc
		if got != orig || got.Code != bpfLD|bpfImm|bpfSizeDW {
			t.Fatalf("insn %d = %+v, object file %+v", off/bpfInsnLength, got, decodeBpfInsn(p.insns[off:]))
		}
		marked++
	}
	if marked != 1 {
		t.Errorf("%d instructions marked BPF_PSEUDO_FUNC, want 1", marked)
	}
}

// TestRelocateCoreSkipsDisabled relocates core_amb.bpf.o against two
// candidates, which fails on the field offset ambiguity, and again with its
// program disabled, which skips its records and leaves its code unchanged.
func TestRelocateCoreSkipsDisabled(t *testing.T) {
	obj, ext, _, kernels := coreCandsObject(t, "core_amb.bpf.o", "core_cands_target.bpf.o")
	if _, err := coreRelocatedInsns(obj, ext, kernels); err == nil {
		t.Fatal("relocation of the AUTO program succeeded, want the ambiguity")
	}

	p := obj.programs[0]
	mustSucceed(t, "SetAutoload(false)", BpfProgramSetAutoload(p, false))
	insns, err := coreRelocatedInsns(obj, ext, kernels)
	if err != nil {
		t.Fatalf("relocation of the DISABLED program: %v", err)
	}
	if !bytes.Equal(insns[p], p.insns) {
		t.Error("CO-RE changed the DISABLED program")
	}
}

// TestBpfProgramLoadErrors checks BpfProgramLoad's refusals before the
// kernel: a nil program, an object that was not loaded, a program that is
// not MANUAL, a subprogram, a program that is loaded, an object whose load
// failed and a closed object.
func TestBpfProgramLoadErrors(t *testing.T) {
	const op = "bpf_program__load"
	checkProgramError(t, BpfProgramLoad(nil), op, unix.EINVAL)

	obj := openProg(t, loadStrategyObject)
	manual := findProgram(t, obj, "tp_manual")
	checkProgramError(t, BpfProgramLoad(manual), op, unix.EINVAL)

	rejected := findProgram(t, obj, "xdp_rejected")
	mustSucceed(t, "SetAutoload(true)", BpfProgramSetAutoload(rejected, true))
	if err := BpfObjectLoad(obj); err == nil {
		t.Fatal("load with xdp_rejected succeeded")
	}
	checkProgramError(t, BpfProgramLoad(manual), op, unix.EINVAL)
	for _, name := range []string{"xdp_auto", "xdp_disabled"} {
		checkProgramError(t, BpfProgramLoad(findProgram(t, obj, name)), op, unix.EINVAL)
	}

	manual.fd = fakeLoadedFD
	checkProgramError(t, BpfProgramLoad(manual), op, unix.EBUSY)
	manual.fd = -1

	// A subprogram cannot be made MANUAL through the setters, so the
	// strategy is set directly to reach the subprogram check.
	sub := openSubprogObject(t, "subprog.bpf.o")
	sub.state = objPrepared
	i := slices.IndexFunc(sub.programs, func(p *BpfProgram) bool { return progIsSubprog(sub, p) })
	sub.programs[i].loadStrategy = BPF_PROG_LOAD_STRATEGY_MANUAL
	err := BpfProgramLoad(sub.programs[i])
	checkProgramError(t, err, op, unix.EINVAL)
	if e := (*Error)(nil); !errors.As(err, &e) || !strings.Contains(e.Log, "not a manually loaded program") {
		t.Errorf("subprogram load error = %v, want the not-manual refusal", err)
	}

	BpfObjectClose(obj)
	checkProgramError(t, BpfProgramLoad(manual), op, unix.EINVAL)
}

// TestBpfObjectPinProgramsUnloaded checks that pinning before the load is
// ENOENT, and that once the load ran, a program without a descriptor fails
// the pin with EINVAL, as libbpf's per-program pin does. Every program is
// DISABLED, so the load succeeds as root and loads nothing; without
// privileges it fails, which leaves no descriptor either.
func TestBpfObjectPinProgramsUnloaded(t *testing.T) {
	const op = "bpf_object__pin_programs"
	obj := openProg(t, loadStrategyObject)
	dir := t.TempDir()
	checkProgramError(t, BpfObjectPinPrograms(obj, dir), op, unix.ENOENT)

	for _, p := range obj.programs {
		mustSucceed(t, "SetAutoload(false)", BpfProgramSetAutoload(p, false))
	}
	if err := BpfObjectLoad(obj); err != nil && !errors.Is(err, unix.EPERM) && !errors.Is(err, unix.EACCES) {
		t.Fatalf("load without programs: %v", err)
	}
	checkProgramError(t, BpfObjectPinPrograms(obj, dir), op, unix.EINVAL)
}

// mustSucceed fails the test when err, the result of what, is not nil.
func mustSucceed(t *testing.T, what string, err error) {
	t.Helper()

	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
}

// checkProgramError requires err to be an *Error with op and errno.
func checkProgramError(t *testing.T, err error, op string, errno unix.Errno) {
	t.Helper()

	var e *Error
	if !errors.As(err, &e) || e.Op != op || e.Errno != errno {
		t.Errorf("error = %#v, want op %s and %v", err, op, errno)
	}
}
