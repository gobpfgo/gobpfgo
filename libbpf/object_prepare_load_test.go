// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"bytes"
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

// TestBpfObjectPrepareThenLoad prepares load_strategy.bpf.o: its maps get
// kernel maps on the numbers they keep through the load, its programs stay
// unloaded and tp_manual's code becomes the relocated one. The load then
// loads xdp_auto alone, and tp_manual stays unloaded until BpfProgramLoad,
// after which it counts in the prepared maps.
func TestBpfObjectPrepareThenLoad(t *testing.T) {
	obj := openProg(t, loadStrategyObject)
	auto, manual := findProgram(t, obj, "xdp_auto"), findProgram(t, obj, "tp_manual")
	own := bytes.Clone(BpfProgramInsns(manual))
	prepareOrSkip(t, obj)

	fds := make(map[string]int)
	for _, m := range objectMaps(obj) {
		fds[BpfMapName(m)] = BpfMapFD(m)
		if kind := fdKind(BpfMapFD(m)); kind != "bpf-map" {
			t.Errorf("map %s: descriptor is a %s after the prepare, want a kernel map", BpfMapName(m), kind)
		}
	}
	for _, p := range []*BpfProgram{auto, manual} {
		if fd := BpfProgramFD(p); fd != -1 {
			t.Errorf("%s: descriptor %d after the prepare, want -1", BpfProgramName(p), fd)
		}
	}
	prepared := BpfProgramInsns(manual)
	if len(prepared) != len(own) || bytes.Equal(prepared, own) {
		t.Errorf("tp_manual code after the prepare is the object file's, want its map loads relocated")
	}

	mustSucceed(t, "load", BpfObjectLoad(obj))
	checkKernelProgType(t, auto, BPF_PROG_TYPE_XDP)
	if fd := BpfProgramFD(manual); fd != -1 {
		t.Fatalf("tp_manual descriptor %d after the object load, want -1", fd)
	}
	for _, m := range objectMaps(obj) {
		if fd := BpfMapFD(m); fd != fds[BpfMapName(m)] {
			t.Errorf("map %s: descriptor %d after the load, want the prepare's %d", BpfMapName(m), fd, fds[BpfMapName(m)])
		}
	}
	if !bytes.Equal(BpfProgramInsns(manual), prepared) {
		t.Errorf("tp_manual code changed by the load")
	}

	mustSucceed(t, "load tp_manual", BpfProgramLoad(manual))
	fireManual(t, obj, manual)
	if runs := mapValue(t, obj, "counts"); runs < manualCalls {
		t.Errorf("counts = %d, want at least %d", runs, manualCalls)
	}
}

// TestBpfProgramLoadAfterPrepare loads tp_manual right after the prepare,
// before the object load, as libbpf allows. The object load then loads the
// AUTO program and leaves tp_manual's descriptor alone, and tp_manual
// counts in the object's maps.
func TestBpfProgramLoadAfterPrepare(t *testing.T) {
	obj := openProg(t, loadStrategyObject)
	manual := findProgram(t, obj, "tp_manual")
	prepareOrSkip(t, obj)

	mustSucceed(t, "load tp_manual", BpfProgramLoad(manual))
	fd := BpfProgramFD(manual)
	mustSucceed(t, "load", BpfObjectLoad(obj))
	checkKernelProgType(t, findProgram(t, obj, "xdp_auto"), BPF_PROG_TYPE_XDP)
	if got := BpfProgramFD(manual); got != fd {
		t.Errorf("tp_manual descriptor %d after the object load, want %d", got, fd)
	}
	fireManual(t, obj, manual)
	if runs := mapValue(t, obj, ".bss"); runs < manualCalls {
		t.Errorf("manual_runs = %d, want at least %d", runs, manualCalls)
	}
}

// TestBpfProgramLogBufRefused turns on xdp_rejected, which the verifier
// refuses, with a log buffer of its own. The load asks for no log first,
// then retries at level 1 into that buffer: the buffer holds the verifier
// log, the error carries the same log, and the object's KernelLogBuf stays
// untouched.
func TestBpfProgramLogBufRefused(t *testing.T) {
	objLog, progLog := make([]byte, prLogSize), make([]byte, prLogSize)
	obj := openLogged(t, objLog, 0)
	prog := findProgram(t, obj, "xdp_rejected")
	mustSucceed(t, "turn on xdp_rejected", BpfProgramSetAutoload(prog, true))
	mustSucceed(t, "set its buffer", BpfProgramSetLogBuf(prog, progLog, uintptr(len(progLog))))
	prepareOrSkip(t, obj)

	err := BpfObjectLoad(obj)
	var lerr *Error
	if !errors.As(err, &lerr) || lerr.Op != "bpf_prog_load" || lerr.Errno != unix.EACCES {
		t.Fatalf("load = %v, want the verifier's bpf_prog_load EACCES", err)
	}
	log := verifierLogString(progLog)
	if log == "" || lerr.Log != "xdp_rejected: "+log {
		t.Errorf("program buffer holds %q, error log %q, want the error to carry the buffer's verifier log", log, lerr.Log)
	}
	if objLog[0] != 0 {
		t.Errorf("object buffer written: %q", verifierLogString(objLog))
	}
}

// TestBpfProgramLogLevelLoad loads xdp_auto with a buffer of its own, once
// at its own level 1, which writes the verifier log of the successful load
// there, and once at level 0, which asks the kernel for no log, so the
// buffer stays empty.
func TestBpfProgramLogLevelLoad(t *testing.T) {
	for _, level := range []uint32{1, 0} {
		progLog := make([]byte, prLogSize)
		obj := openProg(t, loadStrategyObject)
		prog := findProgram(t, obj, "xdp_auto")
		mustSucceed(t, "set the level", BpfProgramSetLogLevel(prog, level))
		mustSucceed(t, "set the buffer", BpfProgramSetLogBuf(prog, progLog, uintptr(len(progLog))))
		prepareOrSkip(t, obj)
		mustSucceed(t, "load", BpfObjectLoad(obj))

		logged := bytes.Contains(progLog, []byte(prProgLogMark))
		if logged != (level != 0) {
			t.Errorf("level %d: buffer holds the verifier statistics %v, want %v: %q", level, logged, level != 0, verifierLogString(progLog))
		}
	}
}
