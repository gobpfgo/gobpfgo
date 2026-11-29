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

	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// TestBpfProgramCloneAuto clones xdp_auto: EINVAL before the prepare, then
// two clones after it, each a new XDP program named xdp_auto, while the
// program keeps descriptor -1 and the object stays prepared. The clones
// outlive the object's close.
func TestBpfProgramCloneAuto(t *testing.T) {
	obj := openProg(t, loadStrategyObject)
	auto := findProgram(t, obj, "xdp_auto")
	fd, err := BpfProgramClone(auto, nil)
	checkCloneRefusal(t, fd, err, "is not prepared")
	prepareOrSkip(t, obj)

	first := mustClone(t, auto, nil)
	second := mustClone(t, auto, nil)
	for _, fd := range []int{first, second} {
		checkCloneInfo(t, fd, BPF_PROG_TYPE_XDP, "xdp_auto")
	}
	if !distinctClones(first, second) {
		t.Errorf("clones %d and %d are the same program", first, second)
	}
	if fd := BpfProgramFD(auto); fd != -1 || obj.state != objPrepared {
		t.Errorf("descriptor %d and state %d after the clones, want -1 and prepared", fd, obj.state)
	}
	BpfObjectClose(obj)
	if progIDOf(first) == 0 {
		t.Errorf("clone %d closed with the object", first)
	}
}

// mustClone clones p with opts, fails the test on an error and closes the
// descriptor when the test ends.
func mustClone(t *testing.T, p *BpfProgram, opts *BpfProgramCloneOpts) int {
	t.Helper()

	fd, err := cloneUntilEnd(t, p, opts)
	if err != nil {
		t.Fatalf("clone %s: %v", BpfProgramName(p), err)
	}
	return fd
}

// checkCloneInfo requires fd to be a kernel program of progType named name.
func checkCloneInfo(t *testing.T, fd int, progType BpfProgType, name string) *sys.ProgInfo {
	t.Helper()

	if fd <= 2 {
		t.Fatalf("clone descriptor %d", fd)
	}
	info, err := sys.ProgInfoByFD(fd)
	mustSucceed(t, "clone info", err)
	if BpfProgType(info.Type) != progType || info.Name != name {
		t.Errorf("clone %d: type %d, name %q, want %d, %q", fd, info.Type, info.Name, progType, name)
	}
	return info
}

// TestBpfProgramCloneManual clones the MANUAL tp_manual after the prepare:
// the clone uses the object's maps, as the relocated code does, and
// BpfProgramLoad still loads the program itself afterwards.
func TestBpfProgramCloneManual(t *testing.T) {
	obj := openProg(t, loadStrategyObject)
	manual := findProgram(t, obj, "tp_manual")
	prepareOrSkip(t, obj)

	clone := mustClone(t, manual, nil)
	info := checkCloneInfo(t, clone, BPF_PROG_TYPE_TRACEPOINT, "tp_manual")
	for _, name := range []string{"target_tgid", "counts"} {
		if id := mapID(t, BpfObjectFindMapByName(obj, name)); !slices.Contains(info.MapIDs, id) {
			t.Errorf("clone maps %v lack %s's %d", info.MapIDs, name, id)
		}
	}
	mustSucceed(t, "load tp_manual", BpfProgramLoad(manual))
	if fd := BpfProgramFD(manual); fd < 0 || fd == clone {
		t.Errorf("tp_manual descriptor %d after its load, clone %d", fd, clone)
	}
}

// TestBpfProgramCloneFentry clones fentry.bpf.o's handle_fentry after the
// prepare, before anything resolved its target: the section's step
// resolves do_sys_openat2 and keeps its BTF id in the program, as libbpf's
// does, and the clone is a tracing program attached there, which kernels
// since 5.17 report. The object has no MANUAL program, so its load
// releases the kernel BTFs, and a clone after it still loads with the
// program's BTF and line records.
func TestBpfProgramCloneFentry(t *testing.T) {
	skipIfKernelLacksFunc(t, fentryTarget)
	obj := openProg(t, "fentry.bpf.o")
	prog := findProgram(t, obj, "handle_fentry")
	prepareOrSkip(t, obj)

	info := checkCloneInfo(t, mustClone(t, prog, nil), BPF_PROG_TYPE_TRACING, "handle_fentry")
	if prog.attachBTFID == 0 {
		t.Fatalf("no attach BTF id kept after the clone")
	}
	if getKernelVersion() >= kernelVersion(5, 17, 0) && info.AttachBtfID != prog.attachBTFID {
		t.Errorf("clone attached to BTF id %d, want the kept %d", info.AttachBtfID, prog.attachBTFID)
	}
	if fd := BpfProgramFD(prog); fd != -1 {
		t.Errorf("handle_fentry descriptor %d after the clone, want -1", fd)
	}

	mustSucceed(t, "load", BpfObjectLoad(obj))
	loaded, err := sys.ProgInfoByFD(BpfProgramFD(prog))
	mustSucceed(t, "handle_fentry info", err)
	after := checkCloneInfo(t, mustClone(t, prog, nil), BPF_PROG_TYPE_TRACING, "handle_fentry")
	if after.BtfID == 0 || after.NrLineInfo == 0 || after.NrLineInfo != loaded.NrLineInfo {
		t.Errorf("clone after the load: BTF %d, %d line records, want BTF and the loaded program's %d", after.BtfID, after.NrLineInfo, loaded.NrLineInfo)
	}
}

// TestBpfProgramCloneLog clones with a log buffer: at level 1 a verified
// program writes the statistics there and the program's own buffer stays
// empty; at level 0 the refused xdp_rejected is tried again at level 1, so
// the buffer and the error carry the verifier log.
func TestBpfProgramCloneLog(t *testing.T) {
	obj := openProg(t, loadStrategyObject)
	auto := findProgram(t, obj, "xdp_auto")
	progLog, cloneLog := make([]byte, clLogSize), make([]byte, clLogSize)
	mustSucceed(t, "set log buffer", BpfProgramSetLogBuf(auto, progLog, uintptr(len(progLog))))
	prepareOrSkip(t, obj)

	mustClone(t, auto, &BpfProgramCloneOpts{LogLevel: 1, LogBuf: cloneLog, LogSize: clLogSize})
	if !bytes.Contains(cloneLog, []byte(prProgLogMark)) || progLog[0] != 0 {
		t.Errorf("level 1: clone log %q, program log %q, want the statistics in the clone's alone", verifierLogString(cloneLog), verifierLogString(progLog))
	}

	clear(cloneLog)
	fd, err := cloneUntilEnd(t, findProgram(t, obj, "xdp_rejected"), &BpfProgramCloneOpts{LogBuf: cloneLog, LogSize: clLogSize})
	var e *Error
	log := verifierLogString(cloneLog)
	if fd != -1 || !errors.As(err, &e) || e.Op != "bpf_prog_load" || e.Errno != unix.EACCES || log == "" || !strings.Contains(e.Log, log) {
		t.Errorf("refused clone = %d, %v with log %q, want EACCES from bpf_prog_load carrying the log", fd, err, log)
	}
}

// TestBpfProgramCloneOverrides checks the overrides the kernel shows: a
// devmap takes a clone of xdp_auto only with BPF_XDP_DEVMAP, and the
// verifier refuses BPF_F_SLEEPABLE for an XDP program, which the program's
// own flags do not have.
func TestBpfProgramCloneOverrides(t *testing.T) {
	obj := openProg(t, loadStrategyObject)
	auto := findProgram(t, obj, "xdp_auto")
	prepareOrSkip(t, obj)
	devmap := newDevmap(t)

	if errno := devmapUpdateErrno(devmap, mustClone(t, auto, nil)); errno != int32(unix.EINVAL) {
		t.Errorf("devmap update with the program's expected attach type: errno %d, want EINVAL", errno)
	}
	if errno := devmapUpdateErrno(devmap, mustClone(t, auto, &BpfProgramCloneOpts{ExpectedAttachType: BPF_XDP_DEVMAP})); errno != 0 {
		t.Errorf("devmap update with BPF_XDP_DEVMAP: errno %d, want 0", errno)
	}

	logBuf := make([]byte, clLogSize)
	_, err := cloneUntilEnd(t, auto, &BpfProgramCloneOpts{ProgFlags: BPF_F_SLEEPABLE, LogBuf: logBuf, LogSize: clLogSize})
	if !errors.Is(err, unix.EINVAL) || !bytes.Contains(logBuf, []byte(clSleepableMark)) {
		t.Errorf("sleepable clone: %v with log %q, want EINVAL and the verifier's refusal", err, verifierLogString(logBuf))
	}
}

// TestBpfProgramCloneFdArray clones xdp_auto, which uses no map, with the
// counts map in a caller's fd array and its count, on a kernel with
// fd_array_cnt: the kernel binds counts to the clone, and to no clone
// without the array.
func TestBpfProgramCloneFdArray(t *testing.T) {
	obj := openProg(t, loadStrategyObject)
	auto := findProgram(t, obj, "xdp_auto")
	prepareOrSkip(t, obj)
	if !featFdArrayCnt.supported() {
		t.Skip("kernel has no fd_array_cnt")
	}

	counts := BpfObjectFindMapByName(obj, "counts")
	plain := checkCloneInfo(t, mustClone(t, auto, nil), BPF_PROG_TYPE_XDP, "xdp_auto")
	bound := checkCloneInfo(t, mustClone(t, auto, &BpfProgramCloneOpts{FdArray: []int{BpfMapFD(counts)}, FdArrayCnt: 1}), BPF_PROG_TYPE_XDP, "xdp_auto")
	if len(plain.MapIDs) != 0 || !slices.Equal(bound.MapIDs, []uint32{mapID(t, counts)}) {
		t.Errorf("maps %v without the array and %v with it, want none and counts' %d", plain.MapIDs, bound.MapIDs, mapID(t, counts))
	}
}

// TestBpfProgramCloneArena clones arena.bpf.o's count_runs, which does not
// refer to the arena, on a kernel with fd_array_cnt: the clone gets the
// arena through the object's fd array, as the object load gives it, and
// does not with a caller's fd array.
func TestBpfProgramCloneArena(t *testing.T) {
	skipWithoutArena(t)
	obj, arena, _ := openArenaForLoad(t)
	prepareOrSkip(t, obj)
	if !featFdArrayCnt.supported() {
		t.Skip("kernel has no fd_array_cnt")
	}

	countRuns := findProgram(t, obj, "count_runs")
	arenaID := mapID(t, arena)
	bound := checkCloneInfo(t, mustClone(t, countRuns, nil), BPF_PROG_TYPE_TRACEPOINT, "count_runs")
	bss := BpfObjectFindMapByName(obj, ".bss")
	own := checkCloneInfo(t, mustClone(t, countRuns, &BpfProgramCloneOpts{FdArray: []int{BpfMapFD(bss)}, FdArrayCnt: 1}), BPF_PROG_TYPE_TRACEPOINT, "count_runs")
	if !slices.Contains(bound.MapIDs, arenaID) || slices.Contains(own.MapIDs, arenaID) {
		t.Errorf("maps %v with the object's array and %v with the caller's, want the arena's %d in the first alone", bound.MapIDs, own.MapIDs, arenaID)
	}
}

// TestBpfProgramCloneFailedLoad clones after a failed object load, which
// closed the object's descriptors, and gets EINVAL.
func TestBpfProgramCloneFailedLoad(t *testing.T) {
	obj := openProg(t, loadStrategyObject)
	mustSucceed(t, "turn on xdp_rejected", BpfProgramSetAutoload(findProgram(t, obj, "xdp_rejected"), true))
	err := BpfObjectLoad(obj)
	if errors.Is(err, unix.EPERM) {
		t.Skipf("bpf() not permitted: %v", err)
	}
	if !errors.Is(err, unix.EACCES) {
		t.Fatalf("load = %v, want the verifier's EACCES", err)
	}

	fd, err := BpfProgramClone(findProgram(t, obj, "xdp_auto"), nil)
	checkCloneRefusal(t, fd, err, "failed to load")
}
