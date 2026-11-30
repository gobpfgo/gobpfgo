// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"encoding/binary"
	"math"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// The section names the handlers register, the fixture and its programs,
// as the prog-handlers scenario names them. Every program starts disabled.
const (
	phObject = "prog_handlers.bpf.o"

	phExactSec = "gobpfgo_handler"
	phSlashSec = "gobpfgo_handler/"
	phPlusSec  = "gobpfgo_handler+"
	phTpSec    = "tp/"
	phXdpSec   = "gobpfgo_xdp"

	phExactProg   = "handler_exact"
	phSlashProg   = "handler_slash"
	phOtherProg   = "handler_other"
	phBuiltinProg = "handler_builtin"
	phXdpProg     = "handler_xdp"
)

// The slots of the counts map handler_slash and handler_other count in,
// and how many getpid calls a case makes after an attach.
const (
	phSlashSlot = 1
	phOtherSlot = 2
	phCalls     = 3
)

// The cookies tell the handlers apart in the callback log.
const (
	phCookieExact int64 = iota + 1
	phCookieSlash
	phCookiePlus
	phCookieFallback
	phCookieTp
	phCookieSetupDevmap
	phCookiePrepareDevmap
	phCookiePlain
	phCookieSetupFail
	phCookiePrepareFail
	phCookieFallback2
)

// phOracle is what the prog-handlers scenario prints.
type phOracle struct {
	Object       string         `json:"object"`
	Register     phRegister     `json:"register"`
	Order        phOrder        `json:"order"`
	Override     phOverride     `json:"override"`
	SetType      phSetType      `json:"set_type"`
	SetupPrepare phSetupPrepare `json:"setup_prepare"`
	Attach       phAttach       `json:"attach"`
	Fallback     phFallback     `json:"fallback"`
}

// phCall is one callback call: its kind, cookie and program, the type and
// expected attach type a setup callback saw, and the settings a prepare
// callback received.
type phCall struct {
	Fn                 string `json:"fn"`
	Cookie             int64  `json:"cookie"`
	Prog               string `json:"prog"`
	Type               uint32 `json:"type"`
	ExpectedAttachType uint32 `json:"expected_attach_type"`
	ProgFlags          uint32 `json:"prog_flags"`
	ProgIfindex        uint32 `json:"prog_ifindex"`
	KernVersionSet     bool   `json:"kern_version_set"`
	AttachBtfID        uint32 `json:"attach_btf_id"`
	AttachProgFD       uint32 `json:"attach_prog_fd"`
	AttachBtfObjFD     uint32 `json:"attach_btf_obj_fd"`
	FdArray            bool   `json:"fd_array"`
	FdArrayCnt         uint32 `json:"fd_array_cnt"`
	LogLevel           uint32 `json:"log_level"`
	LogBuf             bool   `json:"log_buf"`
	LogSize            uint32 `json:"log_size"`
}

// phProgram is what the open gave a program.
type phProgram struct {
	Name               string `json:"name"`
	Section            string `json:"section"`
	Type               uint32 `json:"type"`
	ExpectedAttachType uint32 `json:"expected_attach_type"`
	Flags              uint32 `json:"flags"`
}

// phOpen is an open of the fixture: the callback calls, the errno, the
// first warning and the programs of an object that opened.
type phOpen struct {
	Calls     []phCall    `json:"calls"`
	OpenErrno int32       `json:"open_errno"`
	Warning   string      `json:"warning"`
	Programs  []phProgram `json:"programs"`
}

// phIDs are the ids of the four handlers of the register case.
type phIDs struct {
	Exact    int `json:"exact"`
	Slash    int `json:"slash"`
	Plus     int `json:"plus"`
	Fallback int `json:"fallback"`
}

// phRegister is the register case: the opens under the four handlers and
// after each unregister, the refusals and the next id.
type phRegister struct {
	IDs                     phIDs  `json:"ids"`
	SecondFallbackErrno     int32  `json:"second_fallback_errno"`
	All                     phOpen `json:"all"`
	UnregisterExactErrno    int32  `json:"unregister_exact_errno"`
	WithoutExact            phOpen `json:"without_exact"`
	UnregisterSlashErrno    int32  `json:"unregister_slash_errno"`
	WithoutSlash            phOpen `json:"without_slash"`
	UnregisterPlusErrno     int32  `json:"unregister_plus_errno"`
	WithoutPlus             phOpen `json:"without_plus"`
	UnregisterFallbackErrno int32  `json:"unregister_fallback_errno"`
	WithoutFallback         phOpen `json:"without_fallback"`
	UnregisterZeroErrno     int32  `json:"unregister_zero_errno"`
	UnregisterNegativeErrno int32  `json:"unregister_negative_errno"`
	UnregisterAgainErrno    int32  `json:"unregister_again_errno"`
	UnregisterUnknownErrno  int32  `json:"unregister_unknown_errno"`
	NextID                  int    `json:"next_id"`
	UnregisterNextErrno     int32  `json:"unregister_next_errno"`
}

// phOrder is the open with the plus handler registered first.
type phOrder struct {
	PlusFirst phOpen `json:"plus_first"`
}

// phOverride is the open under a "tp/" handler and after it is gone.
type phOverride struct {
	Registered      phOpen `json:"registered"`
	UnregisterErrno int32  `json:"unregister_errno"`
	Unregistered    phOpen `json:"unregistered"`
}

// phSetType is the attach errnos of the unloaded programs before and
// after BpfProgramSetType.
type phSetType struct {
	ExactUnloadedErrno   int32 `json:"exact_unloaded_errno"`
	ExactSetTypeErrno    int32 `json:"exact_set_type_errno"`
	ExactRetypedErrno    int32 `json:"exact_retyped_errno"`
	OtherUnloadedErrno   int32 `json:"other_unloaded_errno"`
	OtherSetTypeErrno    int32 `json:"other_set_type_errno"`
	OtherRetypedErrno    int32 `json:"other_retyped_errno"`
	BuiltinUnloadedErrno int32 `json:"builtin_unloaded_errno"`
	XdpUnloadedErrno     int32 `json:"xdp_unloaded_errno"`
}

// phLoad is a load: the callback calls, the errno and the first warning.
type phLoad struct {
	Calls   []phCall `json:"calls"`
	Errno   int32    `json:"errno"`
	Warning string   `json:"warning"`
}

// phXdp is handler_xdp under one xdp handler: the open, its expected
// attach type after the open, the load and after it, and whether a devmap
// takes it.
type phXdp struct {
	Open             phOpen  `json:"open"`
	OpenedAttachType *uint32 `json:"opened_attach_type"`
	Load             *phLoad `json:"load"`
	LoadedAttachType *uint32 `json:"loaded_attach_type"`
	DevmapErrno      *int32  `json:"devmap_errno"`
}

// phSetupPrepare is the xdp handler cases.
type phSetupPrepare struct {
	SetupDevmap   phXdp `json:"setup_devmap"`
	PrepareDevmap phXdp `json:"prepare_devmap"`
	Plain         phXdp `json:"plain"`
	SetupFail     phXdp `json:"setup_fail"`
	PrepareFail   phXdp `json:"prepare_fail"`
}

// phAttached is an attach: the callback calls, the errno and, for a link,
// whether the program counted the getpid calls.
type phAttached struct {
	Calls   []phCall `json:"calls"`
	Errno   int32    `json:"errno"`
	Counted *bool    `json:"counted"`
}

// phAttach is the attach case.
type phAttach struct {
	Load  phLoad     `json:"load"`
	Exact phAttached `json:"exact"`
	Slash phAttached `json:"slash"`
}

// phFallback is the case of a program whose fallback handler went away.
type phFallback struct {
	UnregisterErrno int32      `json:"unregister_errno"`
	Load            phLoad     `json:"load"`
	Unregistered    phAttached `json:"unregistered"`
	RegisterErrno   int32      `json:"register_errno"`
	Registered      phAttached `json:"registered"`
}

// readProgHandlersOracle reads prog-handlers.json.
func readProgHandlersOracle(t *testing.T) phOracle {
	t.Helper()

	var f phOracle
	readOracleJSON(t, "prog-handlers.json", &f)
	if f.Object != phObject {
		t.Fatalf("fixture object %q, want %s", f.Object, phObject)
	}
	return f
}

// phRecorder logs the calls of the handler callbacks while active, as the
// scenario's ph_log does inside a calls array.
type phRecorder struct {
	calls  []phCall
	active bool
}

// begin starts a new log.
func (r *phRecorder) begin() {
	r.calls, r.active = []phCall{}, true
}

// end stops the log and returns it.
func (r *phRecorder) end() []phCall {
	r.active = false
	return r.calls
}

// record logs call when the recorder is active.
func (r *phRecorder) record(call phCall) {
	if r.active {
		r.calls = append(r.calls, call)
	}
}

// setupRecord logs the program's type and expected attach type.
func (r *phRecorder) setupRecord(p *BpfProgram, cookie int64) error {
	r.record(phCall{
		Fn: "setup", Cookie: cookie, Prog: BpfProgramName(p),
		Type: uint32(BpfProgramTypeOf(p)), ExpectedAttachType: uint32(BpfProgramExpectedAttachType(p)),
	})
	return nil
}

// setupDevmap logs the call and loads the program for a devmap.
func (r *phRecorder) setupDevmap(p *BpfProgram, cookie int64) error {
	_ = r.setupRecord(p, cookie)
	return BpfProgramSetExpectedAttachType(p, BPF_XDP_DEVMAP)
}

// setupFail logs the call and fails it with EDOM.
func (r *phRecorder) setupFail(p *BpfProgram, cookie int64) error {
	_ = r.setupRecord(p, cookie)
	return unix.EDOM
}

// prepareRecord logs the load settings the callback receives.
func (r *phRecorder) prepareRecord(p *BpfProgram, opts *BpfProgLoadOpts, cookie int64) error {
	r.record(phCall{
		Fn: "prepare", Cookie: cookie, Prog: BpfProgramName(p),
		ExpectedAttachType: uint32(opts.ExpectedAttachType),
		ProgFlags:          opts.ProgFlags,
		ProgIfindex:        opts.ProgIfindex,
		KernVersionSet:     opts.KernVersion != 0,
		AttachBtfID:        opts.AttachBtfID,
		AttachProgFD:       uint32(opts.AttachProgFD),
		AttachBtfObjFD:     uint32(opts.AttachBtfObjFD),
		FdArray:            opts.FdArray != nil,
		FdArrayCnt:         opts.FdArrayCnt,
		LogLevel:           opts.LogLevel,
		LogBuf:             opts.LogBuf != nil,
		LogSize:            opts.LogSize,
	})
	return nil
}

// prepareDevmap logs the call and loads the program for a devmap.
func (r *phRecorder) prepareDevmap(p *BpfProgram, opts *BpfProgLoadOpts, cookie int64) error {
	_ = r.prepareRecord(p, opts, cookie)
	opts.ExpectedAttachType = BPF_XDP_DEVMAP
	return nil
}

// prepareFail logs the call and fails it with ERANGE.
func (r *phRecorder) prepareFail(p *BpfProgram, opts *BpfProgLoadOpts, cookie int64) error {
	_ = r.prepareRecord(p, opts, cookie)
	return unix.ERANGE
}

// attachSection attaches the program to the syscalls tracepoint its
// section names after the last '/', and returns no link for a section
// without one.
func (r *phRecorder) attachSection(p *BpfProgram, cookie int64) (*BpfLink, error) {
	r.record(phCall{Fn: "attach", Cookie: cookie, Prog: BpfProgramName(p)})
	section := BpfProgramSectionName(p)
	slash := strings.LastIndexByte(section, '/')
	if slash < 0 {
		return nil, nil
	}
	return BpfProgramAttachTracepoint(p, "syscalls", section[slash+1:])
}

// attachGetpid attaches the program to sys_enter_getpid, whatever its
// section.
func (r *phRecorder) attachGetpid(p *BpfProgram, cookie int64) (*BpfLink, error) {
	r.record(phCall{Fn: "attach", Cookie: cookie, Prog: BpfProgramName(p)})
	return BpfProgramAttachTracepoint(p, "syscalls", "sys_enter_getpid")
}

// registerHandler registers a handler for sec, nil for the fallback
// handler, and unregisters it when the test ends unless the test did. A
// failed registration fails the test.
func registerHandler(t *testing.T, sec *string, progType BpfProgType, attachType BpfAttachType, opts *LibbpfProgHandlerOpts) int {
	t.Helper()

	id, err := LibbpfRegisterProgHandler(sec, progType, attachType, opts)
	if err != nil {
		t.Fatalf("register %v: %v", sec, err)
	}
	t.Cleanup(func() { _ = LibbpfUnregisterProgHandler(id) })
	return id
}

// phPrograms returns what the open gave each program of obj.
func phPrograms(obj *BpfObject) []phProgram {
	var programs []phProgram
	for p := BpfObjectNextProgram(obj, nil); p != nil; p = BpfObjectNextProgram(obj, p) {
		programs = append(programs, phProgram{
			Name: BpfProgramName(p), Section: BpfProgramSectionName(p), Type: uint32(BpfProgramTypeOf(p)),
			ExpectedAttachType: uint32(BpfProgramExpectedAttachType(p)), Flags: BpfProgramFlags(p),
		})
	}
	return programs
}

// openPh opens the fixture as the scenario's open_json does and returns
// the record and the object, nil when the open failed; the object is
// closed when the test ends.
func (r *phRecorder) openPh(t *testing.T) (phOpen, *BpfObject) {
	t.Helper()

	r.begin()
	obj, err := BpfObjectOpenFile(progsDir+"/"+phObject, nil)
	got := phOpen{Calls: r.end(), OpenErrno: errno32(err), Warning: errorLog(err)}
	if obj != nil {
		t.Cleanup(func() { BpfObjectClose(obj) })
		got.Programs = phPrograms(obj)
	}
	return got, obj
}

// openClosePh opens the fixture as openPh does and closes it.
func (r *phRecorder) openClosePh(t *testing.T) phOpen {
	t.Helper()

	got, obj := r.openPh(t)
	BpfObjectClose(obj)
	return got
}

// TestProgHandlersOracleOpen replays the open half of the prog-handlers
// scenario and compares it with libbpf's: the matching rules, registration
// order and override of a table entry, the registration and
// unregistration errnos, ids that follow each other and are not reused,
// and the attach errnos of unloaded programs before and after
// BpfProgramSetType. It changes the process-wide registry, so it does not
// run in parallel.
func TestProgHandlersOracleOpen(t *testing.T) {
	f := readProgHandlersOracle(t)
	r := &phRecorder{}

	compareOracle(t, "register", replayPhRegister(t, r, f.Register.IDs), f.Register)
	compareOracle(t, "order", replayPhOrder(t, r), f.Order)
	compareOracle(t, "override", replayPhOverride(t, r), f.Override)
	compareOracle(t, "set_type", replayPhSetType(t, r), f.SetType)
}

// replayPhRegister is the scenario's register case. The process may have
// handed out ids before, so the ids are shifted to start where the
// fixture's start.
func replayPhRegister(t *testing.T, r *phRecorder, want phIDs) phRegister {
	var got phRegister
	exact := registerHandler(t, new(phExactSec), BPF_PROG_TYPE_TRACEPOINT, 0, &LibbpfProgHandlerOpts{Cookie: phCookieExact, ProgSetupFn: r.setupRecord})
	slash := registerHandler(t, new(phSlashSec), BPF_PROG_TYPE_TRACEPOINT, 0, &LibbpfProgHandlerOpts{Cookie: phCookieSlash, ProgSetupFn: r.setupRecord})
	plus := registerHandler(t, new(phPlusSec), BPF_PROG_TYPE_KPROBE, 0, nil)
	fallback := registerHandler(t, nil, BPF_PROG_TYPE_TRACEPOINT, 0, &LibbpfProgHandlerOpts{Cookie: phCookieFallback, ProgSetupFn: r.setupRecord})
	shift := exact - want.Exact
	got.IDs = phIDs{Exact: exact - shift, Slash: slash - shift, Plus: plus - shift, Fallback: fallback - shift}

	_, err := LibbpfRegisterProgHandler(nil, BPF_PROG_TYPE_KPROBE, 0, &LibbpfProgHandlerOpts{Cookie: phCookieFallback2})
	got.SecondFallbackErrno = errno32(err)
	got.All = r.openClosePh(t)
	got.UnregisterExactErrno = errno32(LibbpfUnregisterProgHandler(exact))
	got.WithoutExact = r.openClosePh(t)
	got.UnregisterSlashErrno = errno32(LibbpfUnregisterProgHandler(slash))
	got.WithoutSlash = r.openClosePh(t)
	got.UnregisterPlusErrno = errno32(LibbpfUnregisterProgHandler(plus))
	got.WithoutPlus = r.openClosePh(t)
	got.UnregisterFallbackErrno = errno32(LibbpfUnregisterProgHandler(fallback))
	got.WithoutFallback = r.openClosePh(t)
	got.UnregisterZeroErrno = errno32(LibbpfUnregisterProgHandler(0))
	got.UnregisterNegativeErrno = errno32(LibbpfUnregisterProgHandler(-1))
	got.UnregisterAgainErrno = errno32(LibbpfUnregisterProgHandler(exact))
	got.UnregisterUnknownErrno = errno32(LibbpfUnregisterProgHandler(math.MaxInt32))
	next := registerHandler(t, new(phXdpSec), BPF_PROG_TYPE_XDP, BPF_XDP, nil)
	got.NextID = next - shift
	got.UnregisterNextErrno = errno32(LibbpfUnregisterProgHandler(next))
	return got
}

// replayPhOrder is the scenario's order case.
func replayPhOrder(t *testing.T, r *phRecorder) phOrder {
	plus := registerHandler(t, new(phPlusSec), BPF_PROG_TYPE_KPROBE, 0, nil)
	exact := registerHandler(t, new(phExactSec), BPF_PROG_TYPE_TRACEPOINT, 0, &LibbpfProgHandlerOpts{Cookie: phCookieExact, ProgSetupFn: r.setupRecord})
	got := phOrder{PlusFirst: r.openClosePh(t)}
	mustSucceed(t, "unregister exact", LibbpfUnregisterProgHandler(exact))
	mustSucceed(t, "unregister plus", LibbpfUnregisterProgHandler(plus))
	return got
}

// replayPhOverride is the scenario's override case.
func replayPhOverride(t *testing.T, r *phRecorder) phOverride {
	tp := registerHandler(t, new(phTpSec), BPF_PROG_TYPE_KPROBE, 0, &LibbpfProgHandlerOpts{Cookie: phCookieTp, ProgSetupFn: r.setupRecord})
	var got phOverride
	got.Registered = r.openClosePh(t)
	got.UnregisterErrno = errno32(LibbpfUnregisterProgHandler(tp))
	got.Unregistered = r.openClosePh(t)
	return got
}

// replayPhSetType is the scenario's set_type case.
func replayPhSetType(t *testing.T, r *phRecorder) phSetType {
	exact := registerHandler(t, new(phExactSec), BPF_PROG_TYPE_TRACEPOINT, 0, &LibbpfProgHandlerOpts{Cookie: phCookieExact, ProgAttachFn: r.attachSection})
	fallback := registerHandler(t, nil, BPF_PROG_TYPE_TRACEPOINT, 0, &LibbpfProgHandlerOpts{Cookie: phCookieFallback, ProgAttachFn: r.attachGetpid})
	xdp := registerHandler(t, new(phXdpSec), BPF_PROG_TYPE_XDP, BPF_XDP, nil)
	_, obj := r.openPh(t)
	if obj == nil {
		t.Fatalf("open %s failed", phObject)
	}
	prog := func(name string) *BpfProgram { return findProgram(t, obj, name) }

	var got phSetType
	got.ExactUnloadedErrno = unloadedAttachErrno(prog(phExactProg))
	got.ExactSetTypeErrno = errno32(BpfProgramSetType(prog(phExactProg), BPF_PROG_TYPE_KPROBE))
	got.ExactRetypedErrno = unloadedAttachErrno(prog(phExactProg))
	got.OtherUnloadedErrno = unloadedAttachErrno(prog(phOtherProg))
	got.OtherSetTypeErrno = errno32(BpfProgramSetType(prog(phOtherProg), BPF_PROG_TYPE_KPROBE))
	got.OtherRetypedErrno = unloadedAttachErrno(prog(phOtherProg))
	got.BuiltinUnloadedErrno = unloadedAttachErrno(prog(phBuiltinProg))
	got.XdpUnloadedErrno = unloadedAttachErrno(prog(phXdpProg))
	BpfObjectClose(obj)
	for _, id := range []int{xdp, fallback, exact} {
		mustSucceed(t, "unregister", LibbpfUnregisterProgHandler(id))
	}
	return got
}

// TestProgHandlersOracleLoad replays the root half of the prog-handlers
// scenario and compares it with libbpf's: the setup and prepare callbacks
// that give handler_xdp BPF_XDP_DEVMAP, which a devmap shows, their
// failures, the attach callbacks with a link and without one, and a
// program whose fallback handler was unregistered and replaced. It skips
// when bpf() is not permitted.
func TestProgHandlersOracleLoad(t *testing.T) {
	f := readProgHandlersOracle(t)
	r := &phRecorder{}

	devmap, err := BpfMapCreate(BPF_MAP_TYPE_DEVMAP, "ph_devmap", 4, 8, 1, nil)
	if err != nil {
		skipIfNotPermitted(t, err)
		t.Fatalf("create devmap: %v", err)
	}
	t.Cleanup(func() { unix.Close(devmap) })

	compareOracle(t, "setup_prepare", replayPhSetupPrepare(t, r, devmap), f.SetupPrepare)
	compareOracle(t, "attach", replayPhAttach(t, r), f.Attach)
	compareOracle(t, "fallback", replayPhFallback(t, r), f.Fallback)
}

// loadPh turns the program name on and loads obj, as the scenario's
// load_json does.
func (r *phRecorder) loadPh(t *testing.T, obj *BpfObject, name string) phLoad {
	t.Helper()

	mustSucceed(t, "set autoload", BpfProgramSetAutoload(findProgram(t, obj, name), true))
	r.begin()
	err := BpfObjectLoad(obj)
	return phLoad{Calls: r.end(), Errno: errno32(err), Warning: errorLog(err)}
}

// replayPhXdp is the scenario's xdp_case_json: handler_xdp under an xdp
// handler with cookie and the callbacks, put in devmap after the load.
func replayPhXdp(t *testing.T, r *phRecorder, devmap int, cookie int64, setup LibbpfProgSetupFn, prepare LibbpfProgPrepareLoadFn) phXdp {
	id := registerHandler(t, new(phXdpSec), BPF_PROG_TYPE_XDP, BPF_XDP, &LibbpfProgHandlerOpts{Cookie: cookie, ProgSetupFn: setup, ProgPrepareLoadFn: prepare})
	defer func() { mustSucceed(t, "unregister xdp", LibbpfUnregisterProgHandler(id)) }()

	var got phXdp
	open, obj := r.openPh(t)
	got.Open = open
	if obj == nil {
		return got
	}
	defer BpfObjectClose(obj)
	xdp := findProgram(t, obj, phXdpProg)
	got.OpenedAttachType = new(uint32(BpfProgramExpectedAttachType(xdp)))
	load := r.loadPh(t, obj, phXdpProg)
	got.Load = &load
	if load.Errno == int32(unix.EPERM) {
		t.Skipf("bpf() not permitted: %s", load.Warning)
	}
	if load.Errno == 0 {
		got.LoadedAttachType = new(uint32(BpfProgramExpectedAttachType(xdp)))
		got.DevmapErrno = new(devmapUpdateErrno(devmap, BpfProgramFD(xdp)))
	}
	return got
}

// replayPhSetupPrepare is the scenario's setup_prepare case.
func replayPhSetupPrepare(t *testing.T, r *phRecorder, devmap int) phSetupPrepare {
	return phSetupPrepare{
		SetupDevmap:   replayPhXdp(t, r, devmap, phCookieSetupDevmap, r.setupDevmap, nil),
		PrepareDevmap: replayPhXdp(t, r, devmap, phCookiePrepareDevmap, nil, r.prepareDevmap),
		Plain:         replayPhXdp(t, r, devmap, phCookiePlain, nil, nil),
		SetupFail:     replayPhXdp(t, r, devmap, phCookieSetupFail, r.setupFail, nil),
		PrepareFail:   replayPhXdp(t, r, devmap, phCookiePrepareFail, nil, r.prepareFail),
	}
}

// attachPh attaches the program name of obj, as the scenario's attach_json
// does, and for a link reports whether the program counted phCalls getpid
// calls in slot.
func (r *phRecorder) attachPh(t *testing.T, obj *BpfObject, name string, slot uint32) phAttached {
	t.Helper()

	r.begin()
	link, err := BpfProgramAttach(findProgram(t, obj, name))
	got := phAttached{Calls: r.end(), Errno: errno32(err)}
	if link != nil {
		for range phCalls {
			unix.Getpid()
		}
		got.Counted = new(phCount(t, obj, slot) >= phCalls)
		destroyLink(t, link)
	}
	return got
}

// phCount returns counts[slot] of obj.
func phCount(t *testing.T, obj *BpfObject, slot uint32) uint64 {
	t.Helper()

	value := make([]byte, 8)
	key := binary.NativeEndian.AppendUint32(nil, slot)
	if err := BpfMapLookupElem(BpfObjectFindMapByName(obj, "counts"), key, value, 0); err != nil {
		t.Fatalf("look up counts[%d]: %v", slot, err)
	}
	return binary.NativeEndian.Uint64(value)
}

// replayPhAttach is the scenario's attach case.
func replayPhAttach(t *testing.T, r *phRecorder) phAttach {
	exact := registerHandler(t, new(phExactSec), BPF_PROG_TYPE_TRACEPOINT, 0, &LibbpfProgHandlerOpts{Cookie: phCookieExact, ProgAttachFn: r.attachSection})
	slash := registerHandler(t, new(phSlashSec), BPF_PROG_TYPE_TRACEPOINT, 0, &LibbpfProgHandlerOpts{Cookie: phCookieSlash, ProgAttachFn: r.attachSection})
	defer func() {
		mustSucceed(t, "unregister slash", LibbpfUnregisterProgHandler(slash))
		mustSucceed(t, "unregister exact", LibbpfUnregisterProgHandler(exact))
	}()
	_, obj := r.openPh(t)
	if obj == nil {
		t.Fatalf("open %s failed", phObject)
	}
	defer BpfObjectClose(obj)

	var got phAttach
	mustSucceed(t, "set autoload", BpfProgramSetAutoload(findProgram(t, obj, phExactProg), true))
	got.Load = r.loadPh(t, obj, phSlashProg)
	if got.Load.Errno == 0 {
		setMapU32(t, obj, "target_tgid", uint32(unix.Getpid()))
		got.Exact = r.attachPh(t, obj, phExactProg, 0)
		got.Slash = r.attachPh(t, obj, phSlashProg, phSlashSlot)
	}
	return got
}

// replayPhFallback is the scenario's fallback case.
func replayPhFallback(t *testing.T, r *phRecorder) phFallback {
	first := registerHandler(t, nil, BPF_PROG_TYPE_TRACEPOINT, 0, &LibbpfProgHandlerOpts{
		Cookie: phCookieFallback, ProgPrepareLoadFn: r.prepareRecord, ProgAttachFn: r.attachGetpid,
	})
	_, obj := r.openPh(t)
	if obj == nil {
		t.Fatalf("open %s failed", phObject)
	}
	defer BpfObjectClose(obj)

	var got phFallback
	got.UnregisterErrno = errno32(LibbpfUnregisterProgHandler(first))
	got.Load = r.loadPh(t, obj, phOtherProg)
	if got.Load.Errno == 0 {
		setMapU32(t, obj, "target_tgid", uint32(unix.Getpid()))
		got.Unregistered = r.attachPh(t, obj, phOtherProg, phOtherSlot)
		second, err := LibbpfRegisterProgHandler(nil, BPF_PROG_TYPE_KPROBE, 0, &LibbpfProgHandlerOpts{Cookie: phCookieFallback2, ProgAttachFn: r.attachGetpid})
		got.RegisterErrno = errno32(err)
		got.Registered = r.attachPh(t, obj, phOtherProg, phOtherSlot)
		mustSucceed(t, "unregister second fallback", LibbpfUnregisterProgHandler(second))
	}
	return got
}
