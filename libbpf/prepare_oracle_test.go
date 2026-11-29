// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// The fixture of the set_insns tests, a socket filter that keeps the first
// sockLen bytes of a datagram, and what the tests rewrite it to keep.
const (
	setInsnsObject = "set_insns.bpf.o"
	sockLen        = 4
	sockSetLen     = 2
	datagramLen    = 8
)

// bpfMovImm is the opcode of a 64-bit move of an immediate, BPF_ALU64 |
// BPF_MOV | BPF_K.
const bpfMovImm = bpfALU64 | 0xb0 | bpfSourceK

// prLogSize is the size of the kernel log buffers of the log cases, and
// prBtfLogMark and prProgLogMark text the kernel's BTF log and verifier log
// hold on every supported kernel.
const (
	prLogSize     = 65536
	prBtfLogMark  = "magic: 0xeb9f"
	prProgLogMark = "processed "
)

// prOracle is what the prepare scenario prints.
type prOracle struct {
	Kernel  string    `json:"kernel"`
	Prepare prPrepare `json:"prepare"`
	Pin     prPin     `json:"pin"`
	Insns   prInsns   `json:"insns"`
	Log     prLog     `json:"log"`
	Close   prClose   `json:"close"`
}

// prPrepare is the prepare and load of load_strategy.bpf.o with the
// object's state and the setters' errnos after each step.
type prPrepare struct {
	Object           string    `json:"object"`
	OpenSetters      prSetters `json:"open_setters"`
	PrepareErrno     int32     `json:"prepare_errno"`
	Prepared         prState   `json:"prepared"`
	PreparedSetters  prSetters `json:"prepared_setters"`
	PrepareAgain     prRefusal `json:"prepare_again"`
	ManualLoadErrno  int32     `json:"manual_load_errno"`
	LoadErrno        int32     `json:"load_errno"`
	Loaded           prState   `json:"loaded"`
	LoadedSetters    prSetters `json:"loaded_setters"`
	PrepareAfterLoad prRefusal `json:"prepare_after_load"`
	LoadAgain        prRefusal `json:"load_again"`
}

// prSetters is the errno of each setter on the AUTO and MANUAL programs, of
// setting the counts map's autocreate flag and of pinning the programs.
type prSetters struct {
	Auto             prProgSetters `json:"xdp_auto"`
	Manual           prProgSetters `json:"tp_manual"`
	MapSetAutocreate int32         `json:"map_set_autocreate"`
	PinPrograms      int32         `json:"pin_programs"`
}

// prProgSetters is the errno of each program setter given the value the
// program already has.
type prProgSetters struct {
	SetLoadStrategy       int32 `json:"set_load_strategy"`
	SetType               int32 `json:"set_type"`
	SetExpectedAttachType int32 `json:"set_expected_attach_type"`
	SetFlags              int32 `json:"set_flags"`
	SetLogLevel           int32 `json:"set_log_level"`
	SetLogBuf             int32 `json:"set_log_buf"`
	SetInsns              int32 `json:"set_insns"`
}

// prState is what each map's descriptor refers to and whether each program
// has a descriptor, with its instruction count.
type prState struct {
	Maps     []prMapState  `json:"maps"`
	Programs []prProgState `json:"programs"`
}

type prMapState struct {
	Name string `json:"name"`
	FD   string `json:"fd"`
}

type prProgState struct {
	Name    string `json:"name"`
	Loaded  bool   `json:"loaded"`
	InsnCnt uint64 `json:"insn_cnt"`
}

// prRefusal is the errno of a refused call and libbpf's first warning.
type prRefusal struct {
	Errno   int32  `json:"errno"`
	Warning string `json:"warning"`
}

// prPin is the prepare of map_pin.bpf.o under a pin root, a close without
// a load, a second prepare and load that reuse the pinned map, and the
// failed prepares of map_pin_mismatch.bpf.o.
type prPin struct {
	PrepareErrno      int32      `json:"prepare_errno"`
	PreparedPins      []maPin    `json:"prepared_pins"`
	PinKeptAfterClose bool       `json:"pin_kept_after_close"`
	Reuse             prPinReuse `json:"reuse"`
	Mismatch          prMismatch `json:"mismatch"`
	ReusedMismatch    prMismatch `json:"reused_mismatch"`
}

type prPinReuse struct {
	PrepareErrno int32 `json:"prepare_errno"`
	SameMap      bool  `json:"same_map"`
	LoadErrno    int32 `json:"load_errno"`
}

type prMismatch struct {
	Prepare           prRefusal `json:"prepare"`
	Pins              []maPin   `json:"pins"`
	State             prState   `json:"state"`
	LoadAfterErrno    int32     `json:"load_after_errno"`
	PrepareAfterErrno int32     `json:"prepare_after_errno"`
}

// prInsns is sock_len as compiled, then rewritten after a prepare.
type prInsns struct {
	CompiledLoadErrno int32  `json:"compiled_load_errno"`
	CompiledReceived  int32  `json:"compiled_received"`
	PrepareErrno      int32  `json:"prepare_errno"`
	SetInsnsErrno     int32  `json:"set_insns_errno"`
	LoadErrno         int32  `json:"load_errno"`
	Insns             string `json:"insns"`
	Received          int32  `json:"received"`
	SetAfterLoadErrno int32  `json:"set_after_load_errno"`
}

type prLog struct {
	Refused prRefusedLog `json:"refused"`
	Level   prLevelLog   `json:"level"`
}

// prRefusedLog is the load of xdp_rejected with a buffer of its own.
type prRefusedLog struct {
	SetAutoloadErrno int32  `json:"set_autoload_errno"`
	SetLogBufErrno   int32  `json:"set_log_buf_errno"`
	LogLevel         uint32 `json:"log_level"`
	LoadErrno        int32  `json:"load_errno"`
	ProgLogWritten   bool   `json:"prog_log_written"`
	ObjLogWritten    bool   `json:"obj_log_written"`
}

// prLevelLog is a load at kernel log level 1 with xdp_auto's buffer of its
// own and tp_manual at level 2.
type prLevelLog struct {
	AutoLogLevel              uint32 `json:"auto_log_level"`
	SetLogBufErrno            int32  `json:"set_log_buf_errno"`
	AutoLogSize               uint64 `json:"auto_log_size"`
	SetLogLevelErrno          int32  `json:"set_log_level_errno"`
	ManualLogLevel            uint32 `json:"manual_log_level"`
	LoadErrno                 int32  `json:"load_errno"`
	ObjLogHasBtf              bool   `json:"obj_log_has_btf"`
	ObjLogHasStats            bool   `json:"obj_log_has_stats"`
	ProgLogHasStats           bool   `json:"prog_log_has_stats"`
	ManualLoadErrno           int32  `json:"manual_load_errno"`
	ObjLogHasStatsAfterManual bool   `json:"obj_log_has_stats_after_manual"`
}

// prClose is a prepare and a close without a load.
type prClose struct {
	PrepareErrno int32 `json:"prepare_errno"`
	MapsCreated  bool  `json:"maps_created"`
	FDsReleased  bool  `json:"fds_released"`
}

// readPrepareOracle reads prepare.json.
func readPrepareOracle(t *testing.T) prOracle {
	t.Helper()

	var f prOracle
	readOracleJSON(t, "prepare.json", &f)
	if f.Prepare.Object == "" || len(f.Pin.PreparedPins) == 0 {
		t.Fatalf("fixture has no prepare case or pins")
	}
	return f
}

// errno32 returns the errno err carries as the scenario prints it.
func errno32(err error) int32 {
	return int32(errnoOf(err))
}

// prepareOrSkip prepares obj and skips the test when bpf() is not
// permitted, returning the errno of the prepare.
func prepareOrSkip(t *testing.T, obj *BpfObject) int32 {
	t.Helper()

	err := BpfObjectPrepare(obj)
	skipIfNotPermitted(t, err)
	return errno32(err)
}

// TestPrepareOracleSteps prepares load_strategy.bpf.o, loads its MANUAL
// program, loads the object and repeats the refused calls, as the prepare
// scenario does, and compares the state and the setters' errnos after
// each step with libbpf's.
func TestPrepareOracleSteps(t *testing.T) {
	f := readPrepareOracle(t)
	root := maPinRoot(t)

	obj := openProg(t, loadStrategyObject)
	manual := findProgram(t, obj, "tp_manual")
	got := prPrepare{Object: loadStrategyObject, OpenSetters: prSettersOf(t, obj, root)}
	got.PrepareErrno = prepareOrSkip(t, obj)
	got.Prepared = prStateOf(obj)
	got.PreparedSetters = prSettersOf(t, obj, root)
	got.PrepareAgain = prRefusalOf(BpfObjectPrepare(obj), root)
	got.ManualLoadErrno = errno32(BpfProgramLoad(manual))
	got.LoadErrno = errno32(BpfObjectLoad(obj))
	got.Loaded = prStateOf(obj)
	got.LoadedSetters = prSettersOf(t, obj, root)
	got.PrepareAfterLoad = prRefusalOf(BpfObjectPrepare(obj), root)
	got.LoadAgain = prRefusalOf(BpfObjectLoad(obj), root)
	compareOracle(t, "prepare", got, f.Prepare)
}

// prSettersOf records the setters' errnos on obj, as setters_json prints
// them, pinning the programs under root.
func prSettersOf(t *testing.T, obj *BpfObject, root string) prSetters {
	t.Helper()

	counts := BpfObjectFindMapByName(obj, "counts")
	return prSetters{
		Auto:             prProgSettersOf(findProgram(t, obj, "xdp_auto")),
		Manual:           prProgSettersOf(findProgram(t, obj, "tp_manual")),
		MapSetAutocreate: errno32(BpfMapSetAutocreate(counts, BpfMapAutocreate(counts))),
		PinPrograms:      errno32(BpfObjectPinPrograms(obj, root)),
	}
}

// prProgSettersOf calls every program setter on p with the value p already
// has and records the errnos.
func prProgSettersOf(p *BpfProgram) prProgSetters {
	logBuf, logSize := BpfProgramLogBuf(p)
	return prProgSetters{
		SetLoadStrategy:       errno32(BpfProgramSetLoadStrategy(p, BpfProgramLoadStrategy(p))),
		SetType:               errno32(BpfProgramSetType(p, BpfProgramTypeOf(p))),
		SetExpectedAttachType: errno32(BpfProgramSetExpectedAttachType(p, BpfProgramExpectedAttachType(p))),
		SetFlags:              errno32(BpfProgramSetFlags(p, BpfProgramFlags(p))),
		SetLogLevel:           errno32(BpfProgramSetLogLevel(p, BpfProgramLogLevel(p))),
		SetLogBuf:             errno32(BpfProgramSetLogBuf(p, logBuf, logSize)),
		SetInsns:              errno32(BpfProgramSetInsns(p, BpfProgramInsns(p))),
	}
}

// prStateOf records what each map's descriptor refers to and whether each
// program has a descriptor, with its instruction count.
func prStateOf(obj *BpfObject) prState {
	s := prState{Maps: []prMapState{}, Programs: []prProgState{}}
	for _, m := range objectMaps(obj) {
		s.Maps = append(s.Maps, prMapState{Name: BpfMapName(m), FD: fdKind(BpfMapFD(m))})
	}
	for p := BpfObjectNextProgram(obj, nil); p != nil; p = BpfObjectNextProgram(obj, p) {
		s.Programs = append(s.Programs, prProgState{
			Name:    BpfProgramName(p),
			Loaded:  BpfProgramFD(p) >= 0,
			InsnCnt: uint64(BpfProgramInsnCnt(p)),
		})
	}
	return s
}

// prRefusalOf records the errno of err and its log, with root as
// maRootTag, as libbpf's first warning.
func prRefusalOf(err error, root string) prRefusal {
	errno, warning := loadWarning(err, root)
	return prRefusal{Errno: errno, Warning: warning}
}

// TestPrepareOraclePins runs the pin cases of the prepare scenario under a
// new pin root: a prepare pins map_pin.bpf.o's pinned and a close without a
// load keeps the pin, a second prepare takes the pinned map and loads, and
// map_pin_mismatch.bpf.o fails its prepare, unpinning the fresh map it
// pinned, then keeping the one it reused, and refuses a load and a prepare
// afterwards.
func TestPrepareOraclePins(t *testing.T) {
	f := readPrepareOracle(t)
	root := maPinRoot(t)

	obj := openPinned(t, mapPinObject, root)
	got := prPin{PrepareErrno: prepareOrSkip(t, obj), PreparedPins: maPins(obj, root)}
	id := mapID(t, BpfObjectFindMapByName(obj, "pinned"))
	BpfObjectClose(obj)
	_, err := os.Stat(filepath.Join(root, "pinned"))
	got.PinKeptAfterClose = err == nil
	got.Reuse = prPinReuseOf(t, root, id)
	got.Mismatch = prMismatchOf(t, root)
	pinNewMap(t, filepath.Join(root, "fresh"), BPF_MAP_TYPE_ARRAY, 4, 8, 1, 0)
	got.ReusedMismatch = prMismatchOf(t, root)
	compareOracle(t, "pin", got, f.Pin)
}

// prPinReuseOf prepares map_pin.bpf.o under root again and loads it,
// recording whether pinned is the map of id.
func prPinReuseOf(t *testing.T, root string, id uint32) prPinReuse {
	t.Helper()

	obj := openPinned(t, mapPinObject, root)
	got := prPinReuse{PrepareErrno: prepareOrSkip(t, obj)}
	got.SameMap = mapID(t, BpfObjectFindMapByName(obj, "pinned")) == id
	got.LoadErrno = errno32(BpfObjectLoad(obj))
	return got
}

// prMismatchOf prepares map_pin_mismatch.bpf.o under root, which fails, and
// records the refusal, the pins and descriptors after it and the errnos of
// the load and prepare that follow.
func prMismatchOf(t *testing.T, root string) prMismatch {
	t.Helper()

	obj := openPinned(t, mapMismatchObject, root)
	got := prMismatch{Prepare: prRefusalOf(BpfObjectPrepare(obj), root)}
	got.Pins = maPins(obj, root)
	got.State = prStateOf(obj)
	got.LoadAfterErrno = errno32(BpfObjectLoad(obj))
	got.PrepareAfterErrno = errno32(BpfObjectPrepare(obj))
	return got
}

// TestPrepareOracleInsns loads set_insns.bpf.o as compiled, then prepares
// it again, rewrites the length sock_len returns with BpfProgramSetInsns
// and loads it, and compares the errnos, the final instructions and how
// much of a datagram each program lets through with libbpf's.
func TestPrepareOracleInsns(t *testing.T) {
	f := readPrepareOracle(t)

	compiled := openProg(t, setInsnsObject)
	got := prInsns{}
	err := BpfObjectLoad(compiled)
	skipIfNotPermitted(t, err)
	got.CompiledLoadErrno = errno32(err)
	got.CompiledReceived = int32(receivedLen(t, findProgram(t, compiled, "sock_len")))

	obj := openProg(t, setInsnsObject)
	prog := findProgram(t, obj, "sock_len")
	got.PrepareErrno = prepareOrSkip(t, obj)
	got.SetInsnsErrno = errno32(BpfProgramSetInsns(prog, rewriteSockLen(t, BpfProgramInsns(prog))))
	got.LoadErrno = errno32(BpfObjectLoad(obj))
	got.Insns = hex.EncodeToString(BpfProgramInsns(prog))
	got.Received = int32(receivedLen(t, prog))
	got.SetAfterLoadErrno = errno32(BpfProgramSetInsns(prog, BpfProgramInsns(prog)))
	compareOracle(t, "insns", got, f.Insns)
}

// rewriteSockLen returns a copy of insns in which the move of sockLen into
// r0 moves sockSetLen, and fails the test when there is no such move.
func rewriteSockLen(t *testing.T, insns []byte) []byte {
	t.Helper()

	out := bytes.Clone(insns)
	for off := 0; off+bpfInsnLength <= len(out); off += bpfInsnLength {
		insn := decodeBpfInsn(out[off:])
		if insn.Code == bpfMovImm && insn.Dst == 0 && insn.Imm == sockLen {
			insn.Imm = sockSetLen
			encodeBpfInsn(out[off:], insn)
			return out
		}
	}
	t.Fatalf("no move of %d into r0 in %x", sockLen, insns)
	return nil
}

// receivedLen attaches the socket filter prog to the receiving end of a new
// datagram socket pair, sends datagramLen bytes through it and returns how
// many arrived.
func receivedLen(t *testing.T, prog *BpfProgram) int {
	t.Helper()

	sv, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	mustSucceed(t, "socketpair", err)
	defer unix.Close(sv[0])
	defer unix.Close(sv[1])
	mustSucceed(t, "attach "+BpfProgramName(prog), unix.SetsockoptInt(sv[1], unix.SOL_SOCKET, unix.SO_ATTACH_BPF, BpfProgramFD(prog)))
	data := make([]byte, datagramLen)
	copy(data, "gobpfgo")
	if _, err := unix.Write(sv[0], data); err != nil {
		t.Fatalf("send: %v", err)
	}
	buf := make([]byte, 64)
	n, _, err := unix.Recvfrom(sv[1], buf, unix.MSG_DONTWAIT)
	mustSucceed(t, "receive", err)
	return n
}

// TestPrepareOracleLog loads xdp_rejected, which the verifier refuses, with
// a log buffer of its own, and load_strategy.bpf.o at kernel log level 1
// with xdp_auto's buffer of its own and tp_manual at level 2, and compares
// the levels, the errnos and which buffer holds which log with libbpf's.
func TestPrepareOracleLog(t *testing.T) {
	f := readPrepareOracle(t)

	compareOracle(t, "refused", refusedLogOf(t), f.Log.Refused)
	compareOracle(t, "level", levelLogOf(t), f.Log.Level)
}

// openLogged opens load_strategy.bpf.o with objLog as its kernel log buffer
// and level as its kernel log level.
func openLogged(t *testing.T, objLog []byte, level uint32) *BpfObject {
	t.Helper()

	return openProgOpts(t, loadStrategyObject, &BpfObjectOpenOpts{
		KernelLogBuf:   objLog,
		KernelLogSize:  uintptr(len(objLog)),
		KernelLogLevel: level,
	})
}

// refusedLogOf runs the refused log case of the prepare scenario. The
// verifier refuses the program with EACCES, so only EPERM, which an
// unprivileged caller gets for the object's BTF, skips the test.
func refusedLogOf(t *testing.T) prRefusedLog {
	t.Helper()

	objLog, progLog := make([]byte, prLogSize), make([]byte, prLogSize)
	obj := openLogged(t, objLog, 0)
	prog := findProgram(t, obj, "xdp_rejected")
	got := prRefusedLog{
		SetAutoloadErrno: errno32(BpfProgramSetAutoload(prog, true)),
		SetLogBufErrno:   errno32(BpfProgramSetLogBuf(prog, progLog, uintptr(len(progLog)))),
		LogLevel:         BpfProgramLogLevel(prog),
	}
	err := BpfObjectLoad(obj)
	if errors.Is(err, unix.EPERM) {
		t.Skipf("bpf() not permitted: %v", err)
	}
	got.LoadErrno = errno32(err)
	got.ProgLogWritten = progLog[0] != 0
	got.ObjLogWritten = objLog[0] != 0
	return got
}

// levelLogOf runs the level log case of the prepare scenario.
func levelLogOf(t *testing.T) prLevelLog {
	t.Helper()

	objLog, progLog := make([]byte, prLogSize), make([]byte, prLogSize)
	obj := openLogged(t, objLog, 1)
	auto, manual := findProgram(t, obj, "xdp_auto"), findProgram(t, obj, "tp_manual")
	got := prLevelLog{
		AutoLogLevel:   BpfProgramLogLevel(auto),
		SetLogBufErrno: errno32(BpfProgramSetLogBuf(auto, progLog, uintptr(len(progLog)))),
	}
	_, size := BpfProgramLogBuf(auto)
	got.AutoLogSize = uint64(size)
	got.SetLogLevelErrno = errno32(BpfProgramSetLogLevel(manual, 2))
	got.ManualLogLevel = BpfProgramLogLevel(manual)
	err := BpfObjectLoad(obj)
	skipIfNotPermitted(t, err)
	got.LoadErrno = errno32(err)
	got.ObjLogHasBtf = bytes.Contains(objLog, []byte(prBtfLogMark))
	got.ObjLogHasStats = bytes.Contains(objLog, []byte(prProgLogMark))
	got.ProgLogHasStats = bytes.Contains(progLog, []byte(prProgLogMark))
	got.ManualLoadErrno = errno32(BpfProgramLoad(manual))
	got.ObjLogHasStatsAfterManual = bytes.Contains(objLog, []byte(prProgLogMark))
	return got
}

// TestPrepareOracleClose prepares load_strategy.bpf.o and closes it without
// a load, and compares with libbpf whether the prepare created kernel maps
// and whether the close released every BPF descriptor the open and the
// prepare made.
func TestPrepareOracleClose(t *testing.T) {
	f := readPrepareOracle(t)

	mapsBefore, fdsBefore := fdCount(t, isBpfMapFD), fdCount(t, isBpfFD)
	obj := openProg(t, loadStrategyObject)
	got := prClose{PrepareErrno: prepareOrSkip(t, obj)}
	got.MapsCreated = fdCount(t, isBpfMapFD) > mapsBefore
	BpfObjectClose(obj)
	got.FDsReleased = fdCount(t, isBpfFD) == fdsBefore
	compareOracle(t, "close", got, f.Close)
}

// isBpfFD reports whether target, what /proc/self/fd shows for a
// descriptor, is a BPF object, such as a map, a program or a BTF, or a
// placeholder memfd, and isBpfMapFD whether it is a kernel map.
func isBpfFD(target string) bool {
	return strings.HasPrefix(target, "anon_inode:bpf") || target == "anon_inode:btf" || target == placeholderTarget
}

func isBpfMapFD(target string) bool {
	return target == "anon_inode:bpf-map"
}

// fdCount returns how many of the process's descriptors match.
func fdCount(t *testing.T, match func(target string) bool) int {
	t.Helper()

	entries, err := os.ReadDir("/proc/self/fd")
	mustSucceed(t, "read /proc/self/fd", err)
	cnt := 0
	for _, e := range entries {
		target, err := os.Readlink(filepath.Join("/proc/self/fd", e.Name()))
		if err == nil && match(target) {
			cnt++
		}
	}
	return cnt
}
