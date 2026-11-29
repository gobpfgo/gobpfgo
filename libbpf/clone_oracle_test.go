// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// clLogSize is the size of the kernel log buffers of the log case, and
// clSleepableMark text the verifier log holds on every supported kernel
// when it refuses BPF_F_SLEEPABLE for a program type that cannot sleep.
// The statistics line of a verified program is prProgLogMark.
const (
	clLogSize       = 65536
	clSleepableMark = "sleepable"
)

// clLoIfindex is the loopback interface, which every network namespace has.
const clLoIfindex = 1

// clOracle is what the clone scenario prints.
type clOracle struct {
	Kernel   string     `json:"kernel"`
	Clone    clClone    `json:"clone"`
	Log      clLog      `json:"log"`
	Override clOverride `json:"override"`
}

// clClone is the clones of load_strategy.bpf.o's programs before the
// prepare, after it, after the load and after the close.
type clClone struct {
	Object              string `json:"object"`
	BeforePrepareErrno  int32  `json:"before_prepare_errno"`
	PrepareErrno        int32  `json:"prepare_errno"`
	First               clInfo `json:"first"`
	Second              clInfo `json:"second"`
	Distinct            bool   `json:"distinct"`
	AutoLoaded          bool   `json:"auto_loaded"`
	Manual              clInfo `json:"manual"`
	ManualLoadErrno     int32  `json:"manual_load_errno"`
	ManualLoaded        bool   `json:"manual_loaded"`
	Disabled            clInfo `json:"disabled"`
	LoadErrno           int32  `json:"load_errno"`
	AutoLoadedAfterLoad bool   `json:"auto_loaded_after_load"`
	AfterLoad           clInfo `json:"after_load"`
	AfterLoadDistinct   bool   `json:"after_load_distinct"`
	CloneKeptAfterClose bool   `json:"clone_kept_after_close"`
}

// clInfo is the errno of a clone and, for a descriptor, the kernel's type
// and name of the program, whether it has BTF and its line record count.
type clInfo struct {
	Errno      int32  `json:"errno"`
	Type       uint32 `json:"type"`
	Name       string `json:"name"`
	HasBtf     bool   `json:"has_btf"`
	NrLineInfo uint32 `json:"nr_line_info"`
}

// clLog is the clones with log buffers and levels, xdp_auto having a
// buffer of its own at level 1.
type clLog struct {
	SetLogBufErrno   int32    `json:"set_log_buf_errno"`
	SetLogLevelErrno int32    `json:"set_log_level_errno"`
	PrepareErrno     int32    `json:"prepare_errno"`
	Default          clLogged `json:"default"`
	Level            clLogged `json:"level"`
	Refused          clLogged `json:"refused"`
	NoSize           clLogged `json:"no_size"`
	Sleepable        clLogged `json:"sleepable"`
}

// clLogged is the errno of a clone, whether its buffer holds text and the
// case's mark, and whether the program's own buffer holds text.
type clLogged struct {
	Errno          int32 `json:"errno"`
	LogWritten     bool  `json:"log_written"`
	LogHasMark     bool  `json:"log_has_mark"`
	ProgLogWritten bool  `json:"prog_log_written"`
}

// clOverride is the clones with the program's expected attach type and
// BPF_XDP_DEVMAP and whether a devmap takes each, and a clone with both
// attach descriptors.
type clOverride struct {
	PrepareErrno       int32 `json:"prepare_errno"`
	DefaultErrno       int32 `json:"default_errno"`
	DefaultDevmapErrno int32 `json:"default_devmap_errno"`
	DevmapErrno        int32 `json:"devmap_errno"`
	DevmapDevmapErrno  int32 `json:"devmap_devmap_errno"`
	BothFdsErrno       int32 `json:"both_fds_errno"`
}

// readCloneOracle reads clone.json.
func readCloneOracle(t *testing.T) clOracle {
	t.Helper()

	var f clOracle
	readOracleJSON(t, "clone.json", &f)
	if f.Clone.Object == "" {
		t.Fatalf("fixture has no clone case")
	}
	return f
}

// cloneUntilEnd clones p with opts and closes the descriptor, if any, when
// the test ends.
func cloneUntilEnd(t *testing.T, p *BpfProgram, opts *BpfProgramCloneOpts) (int, error) {
	t.Helper()

	fd, err := BpfProgramClone(p, opts)
	if fd >= 0 {
		t.Cleanup(func() { unix.Close(fd) })
	}
	return fd, err
}

// clInfoOf records a clone that returned fd and err, as clone_json prints it.
func clInfoOf(fd int, err error) clInfo {
	got := clInfo{Errno: errno32(err)}
	if fd < 0 {
		return got
	}
	if info, err := sys.ProgInfoByFD(fd); err == nil {
		got.Type, got.Name = info.Type, info.Name
		got.HasBtf, got.NrLineInfo = info.BtfID != 0, info.NrLineInfo
	}
	return got
}

// progIDOf returns the kernel id of the program fd refers to, or 0.
func progIDOf(fd int) uint32 {
	if fd < 0 {
		return 0
	}
	info, err := sys.ProgInfoByFD(fd)
	if err != nil {
		return 0
	}
	return info.ID
}

// distinctClones reports whether a and b are different descriptors of
// different kernel programs.
func distinctClones(a, b int) bool {
	return a != b && progIDOf(a) != progIDOf(b)
}

// TestCloneOracleClone clones load_strategy.bpf.o's programs as the clone
// case of the clone scenario does, before the prepare, after it, after the
// load and after the close, and compares every clone and the programs'
// own descriptors with libbpf's.
func TestCloneOracleClone(t *testing.T) {
	f := readCloneOracle(t)

	obj := openProg(t, loadStrategyObject)
	auto, manual := findProgram(t, obj, "xdp_auto"), findProgram(t, obj, "tp_manual")
	got := clClone{Object: loadStrategyObject}
	_, err := BpfProgramClone(auto, nil)
	got.BeforePrepareErrno = errno32(err)
	got.PrepareErrno = prepareOrSkip(t, obj)

	first, err := cloneUntilEnd(t, auto, nil)
	got.First = clInfoOf(first, err)
	second, err := cloneUntilEnd(t, auto, nil)
	got.Second = clInfoOf(second, err)
	got.Distinct = distinctClones(first, second)
	got.AutoLoaded = BpfProgramFD(auto) >= 0
	got.Manual = clInfoOf(cloneUntilEnd(t, manual, nil))
	got.ManualLoadErrno = errno32(BpfProgramLoad(manual))
	got.ManualLoaded = BpfProgramFD(manual) >= 0
	got.Disabled = clInfoOf(cloneUntilEnd(t, findProgram(t, obj, "xdp_disabled"), nil))

	got.LoadErrno = errno32(BpfObjectLoad(obj))
	got.AutoLoadedAfterLoad = BpfProgramFD(auto) >= 0
	loaded, err := cloneUntilEnd(t, auto, nil)
	got.AfterLoad = clInfoOf(loaded, err)
	got.AfterLoadDistinct = distinctClones(loaded, BpfProgramFD(auto))
	BpfObjectClose(obj)
	got.CloneKeptAfterClose = progIDOf(first) != 0
	compareOracle(t, "clone", got, f.Clone)
}

// TestCloneOracleLog runs the log case of the clone scenario: xdp_auto has
// a buffer of its own at level 1, which a clone never uses, and clones
// write the buffer they are given at level 1, or at level 0 only when the
// load fails, refuse a buffer without a size, and log the refusal of
// BPF_F_SLEEPABLE. It compares the errnos and the buffers with libbpf's.
func TestCloneOracleLog(t *testing.T) {
	f := readCloneOracle(t)

	obj := openProg(t, loadStrategyObject)
	auto := findProgram(t, obj, "xdp_auto")
	progLog, cloneLog := make([]byte, clLogSize), make([]byte, clLogSize)
	got := clLog{
		SetLogBufErrno:   errno32(BpfProgramSetLogBuf(auto, progLog, uintptr(len(progLog)))),
		SetLogLevelErrno: errno32(BpfProgramSetLogLevel(auto, 1)),
	}
	got.PrepareErrno = prepareOrSkip(t, obj)

	logged := func(p *BpfProgram, opts *BpfProgramCloneOpts, mark string) clLogged {
		clear(cloneLog)
		fd, err := BpfProgramClone(p, opts)
		if fd >= 0 {
			unix.Close(fd)
		}
		return clLogged{
			Errno:          errno32(err),
			LogWritten:     cloneLog[0] != 0,
			LogHasMark:     bytes.Contains(cloneLog, []byte(mark)),
			ProgLogWritten: progLog[0] != 0,
		}
	}
	withLog := func(opts BpfProgramCloneOpts) *BpfProgramCloneOpts {
		opts.LogBuf, opts.LogSize = cloneLog, uint32(len(cloneLog))
		return &opts
	}
	got.Default = logged(auto, nil, prProgLogMark)
	got.Level = logged(auto, withLog(BpfProgramCloneOpts{LogLevel: 1}), prProgLogMark)
	got.Refused = logged(findProgram(t, obj, "xdp_rejected"), withLog(BpfProgramCloneOpts{}), prProgLogMark)
	got.NoSize = logged(auto, &BpfProgramCloneOpts{LogBuf: cloneLog}, prProgLogMark)
	got.Sleepable = logged(auto, withLog(BpfProgramCloneOpts{ProgFlags: BPF_F_SLEEPABLE}), clSleepableMark)
	compareOracle(t, "log", got, f.Log)
}

// TestCloneOracleOverride runs the override case of the clone scenario:
// a devmap refuses a clone of xdp_auto with its own expected attach type
// and takes one with BPF_XDP_DEVMAP, and a clone with both an attach
// program and an attach BTF object descriptor is refused. It compares the
// errnos with libbpf's.
func TestCloneOracleOverride(t *testing.T) {
	f := readCloneOracle(t)

	obj := openProg(t, loadStrategyObject)
	auto := findProgram(t, obj, "xdp_auto")
	got := clOverride{PrepareErrno: prepareOrSkip(t, obj)}
	devmap := newDevmap(t)

	plain, err := cloneUntilEnd(t, auto, nil)
	got.DefaultErrno = errno32(err)
	got.DefaultDevmapErrno = devmapUpdateErrno(devmap, plain)
	devmapProg, err := cloneUntilEnd(t, auto, &BpfProgramCloneOpts{ExpectedAttachType: BPF_XDP_DEVMAP})
	got.DevmapErrno = errno32(err)
	got.DevmapDevmapErrno = devmapUpdateErrno(devmap, devmapProg)
	_, err = cloneUntilEnd(t, auto, &BpfProgramCloneOpts{AttachProgFD: 1, AttachBtfObjFD: 1})
	got.BothFdsErrno = errno32(err)
	compareOracle(t, "override", got, f.Override)
}

// newDevmap creates a one-slot devmap whose values carry a program, closed
// when the test ends.
func newDevmap(t *testing.T) int {
	t.Helper()

	fd, err := BpfMapCreate(BPF_MAP_TYPE_DEVMAP, "cl_devmap", 4, 8, 1, nil)
	mustSucceed(t, "create devmap", err)
	t.Cleanup(func() { unix.Close(fd) })
	return fd
}

// devmapUpdateErrno puts the XDP program fd into slot 0 of devmap with the
// loopback interface, as a struct bpf_devmap_val, and returns the errno.
// The kernel takes only a program loaded with BPF_XDP_DEVMAP.
func devmapUpdateErrno(devmap, fd int) int32 {
	val := binary.NativeEndian.AppendUint32(nil, clLoIfindex)
	val = binary.NativeEndian.AppendUint32(val, uint32(fd))
	return errno32(sys.MapUpdateElem(devmap, make([]byte, 4), val, 0))
}
