// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// manualCalls is how many getppid calls fireManual makes.
const manualCalls = 3

// TestLoadStrategyObjectLoad loads load_strategy.bpf.o as compiled. Only
// xdp_auto reaches the kernel; the '?' programs, xdp_rejected among them,
// which the verifier refuses, keep descriptor -1 and their own code, and so
// does the '!' program until BpfProgramLoad loads it, once. The program it
// loads counts its runs in the object's counts map and .bss.
func TestLoadStrategyObjectLoad(t *testing.T) {
	obj := loadTestObject(t, progsDir+"/"+loadStrategyObject)
	defer BpfObjectClose(obj)

	checkKernelProgType(t, findProgram(t, obj, "xdp_auto"), BPF_PROG_TYPE_XDP)
	for _, name := range []string{"xdp_disabled", "xdp_rejected", "xdp_untyped", "tp_manual"} {
		if fd := BpfProgramFD(findProgram(t, obj, name)); fd != -1 {
			t.Errorf("%s: descriptor %d after the object load, want -1", name, fd)
		}
	}
	for _, name := range []string{"xdp_disabled", "xdp_rejected", "xdp_untyped"} {
		p := findProgram(t, obj, name)
		own := sectionInsns(t, obj, p.secIdx)[p.secInsnOff*bpfInsnLength : (p.secInsnOff+p.secInsnCnt)*bpfInsnLength]
		if !bytes.Equal(BpfProgramInsns(p), own) {
			t.Errorf("%s: instructions changed by the load", name)
		}
	}

	manual := findProgram(t, obj, "tp_manual")
	if err := BpfProgramLoad(manual); err != nil {
		t.Fatalf("BpfProgramLoad(tp_manual): %v", err)
	}
	checkKernelProgType(t, manual, BPF_PROG_TYPE_TRACEPOINT)
	checkProgramError(t, BpfProgramLoad(manual), "bpf_program__load", unix.EBUSY)
	for _, name := range []string{"xdp_auto", "xdp_disabled"} {
		checkProgramError(t, BpfProgramLoad(findProgram(t, obj, name)), "bpf_program__load", unix.EINVAL)
	}

	fireManual(t, obj, manual)
	if runs := mapValue(t, obj, "counts"); runs < manualCalls {
		t.Errorf("counts = %d, want at least %d", runs, manualCalls)
	}
	if runs := mapValue(t, obj, ".bss"); runs < manualCalls {
		t.Errorf("manual_runs = %d, want at least %d", runs, manualCalls)
	}
}

// TestLoadStrategyManualReusedMap reuses a map of its own for counts after
// the object load. The descriptor keeps its number, so tp_manual, loaded
// afterwards from the code the object load relocated, counts in the new
// map, as with libbpf's reuse.
func TestLoadStrategyManualReusedMap(t *testing.T) {
	obj := loadTestObject(t, progsDir+"/"+loadStrategyObject)
	defer BpfObjectClose(obj)

	fd, err := BpfMapCreate(BPF_MAP_TYPE_ARRAY, "reused_counts", 4, 8, 1, nil)
	if err != nil {
		t.Fatalf("create map: %v", err)
	}
	defer unix.Close(fd)
	counts := BpfObjectFindMapByName(obj, "counts")
	before := BpfMapFD(counts)
	if err := BpfMapReuseFD(counts, fd); err != nil {
		t.Fatalf("reuse after the load: %v", err)
	}
	if got := BpfMapFD(counts); got != before {
		t.Fatalf("counts descriptor %d after the reuse, want %d", got, before)
	}

	manual := findProgram(t, obj, "tp_manual")
	if err := BpfProgramLoad(manual); err != nil {
		t.Fatalf("BpfProgramLoad(tp_manual): %v", err)
	}
	fireManual(t, obj, manual)

	value := make([]byte, 8)
	if err := sys.MapLookupElem(fd, make([]byte, 4), value, 0); err != nil {
		t.Fatalf("lookup the reused map: %v", err)
	}
	if runs := binary.NativeEndian.Uint64(value); runs < manualCalls {
		t.Errorf("reused map count = %d, want at least %d", runs, manualCalls)
	}
}

// TestLoadStrategySetAutoload turns xdp_disabled on before the load, which
// then loads it, and leaves the other '?' programs out.
func TestLoadStrategySetAutoload(t *testing.T) {
	obj := openProg(t, loadStrategyObject)
	p := findProgram(t, obj, "xdp_disabled")
	mustSucceed(t, "SetAutoload(true)", BpfProgramSetAutoload(p, true))
	loadOrSkip(t, obj)

	checkKernelProgType(t, p, BPF_PROG_TYPE_XDP)
	if fd := BpfProgramFD(findProgram(t, obj, "xdp_rejected")); fd != -1 {
		t.Errorf("xdp_rejected: descriptor %d, want -1", fd)
	}
}

// TestLoadStrategyRejected turns xdp_rejected on, which the verifier
// refuses with EACCES, as it does for libbpf, so the object load fails on
// it: the '?' program reaches the kernel only when it is turned on.
func TestLoadStrategyRejected(t *testing.T) {
	obj := openProg(t, loadStrategyObject)
	mustSucceed(t, "SetAutoload(true)", BpfProgramSetAutoload(findProgram(t, obj, "xdp_rejected"), true))

	err := BpfObjectLoad(obj)
	var e *Error
	if !errors.As(err, &e) || e.Op != "bpf_prog_load" {
		skipIfNotPermitted(t, err)
		t.Fatalf("load error = %v, want the verifier's refusal of xdp_rejected", err)
	}
	if e.Errno != unix.EACCES || !strings.HasPrefix(e.Log, "xdp_rejected: ") {
		t.Errorf("load error %v with log %q, want EACCES for xdp_rejected", e.Errno, e.Log)
	}
}

// TestLoadStrategySetType gives xdp_untyped, whose section has no
// definition, the XDP type and turns it on: it loads as an XDP program and
// keeps its section name. Turned on without a type, it fails the load with
// libbpf's EINVAL.
func TestLoadStrategySetType(t *testing.T) {
	obj := openProg(t, loadStrategyObject)
	p := findProgram(t, obj, "xdp_untyped")
	mustSucceed(t, "SetAutoload(true)", BpfProgramSetAutoload(p, true))
	err := BpfObjectLoad(obj)
	var e *Error
	if !errors.As(err, &e) || e.Op != "bpf_object__load" || e.Errno != unix.EINVAL {
		skipIfNotPermitted(t, err)
		t.Fatalf("load without a type = %v, want bpf_object__load and EINVAL", err)
	}
	if want := "prog 'xdp_untyped': missing BPF prog type, check ELF section name 'gobpfgo_untyped'"; e.Log != want {
		t.Errorf("log = %q, want %q", e.Log, want)
	}

	obj = openProg(t, loadStrategyObject)
	p = findProgram(t, obj, "xdp_untyped")
	mustSucceed(t, "SetType(XDP)", BpfProgramSetType(p, BPF_PROG_TYPE_XDP))
	mustSucceed(t, "SetAutoload(true)", BpfProgramSetAutoload(p, true))
	loadOrSkip(t, obj)

	checkKernelProgType(t, p, BPF_PROG_TYPE_XDP)
	if got := BpfProgramSectionName(p); got != "gobpfgo_untyped" {
		t.Errorf("section = %q, want gobpfgo_untyped", got)
	}
}

// fireManual limits tp_manual of obj to this process, attaches it through
// its section and calls getppid manualCalls times.
func fireManual(t *testing.T, obj *BpfObject, manual *BpfProgram) {
	t.Helper()

	setMapU32(t, obj, "target_tgid", uint32(os.Getpid()))
	link, err := BpfProgramAttach(manual)
	if err != nil {
		t.Fatalf("attach tp_manual: %v", err)
	}
	defer destroyLink(t, link)
	for range manualCalls {
		unix.Getppid()
	}
}

// loadOrSkip loads obj and skips the test when bpf() is not permitted.
func loadOrSkip(t *testing.T, obj *BpfObject) {
	t.Helper()

	if err := BpfObjectLoad(obj); err != nil {
		skipIfNotPermitted(t, err)
		t.Fatalf("load: %v", err)
	}
}

// checkKernelProgType requires p to be loaded with the kernel reporting
// progType for it.
func checkKernelProgType(t *testing.T, p *BpfProgram, progType BpfProgType) {
	t.Helper()

	if BpfProgramFD(p) < 0 {
		t.Fatalf("%s is not loaded", BpfProgramName(p))
	}
	info, err := BpfProgramInfo(p)
	if err != nil {
		t.Fatalf("%s: BpfProgramInfo: %v", BpfProgramName(p), err)
	}
	if BpfProgType(info.Type) != progType {
		t.Errorf("%s: kernel program type %d, want %d", BpfProgramName(p), info.Type, progType)
	}
}
