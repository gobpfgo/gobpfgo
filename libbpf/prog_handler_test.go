// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"errors"
	"math"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// TestSecMatches checks the three matching rules on the names custom
// handlers use: an exact name, a name that ends in '/' and one that ends
// in '+', and that an empty name matches only an empty section.
func TestSecMatches(t *testing.T) {
	tests := []struct {
		sec, section string
		want         bool
	}{
		{"abc", "abc", true},
		{"abc", "abc/x", false},
		{"abc", "ab", false},
		{"abc/", "abc/x", true},
		{"abc/", "abc/", true},
		{"abc/", "abc", false},
		{"abc/", "abcx", false},
		{"abc+", "abc", true},
		{"abc+", "abc/x", true},
		{"abc+", "abcx", false},
		{"abc+", "ab", false},
		{"", "", true},
		{"", "abc", false},
	}
	for _, tt := range tests {
		if got := secMatches(tt.sec, tt.section); got != tt.want {
			t.Errorf("secMatches(%q, %q) = %v, want %v", tt.sec, tt.section, got, tt.want)
		}
	}
}

// findDefName names what findProgSecDef found for section: the table
// entry's name, "custom:" and the handler's section, "fallback", or "".
func findDefName(section string) string {
	def, h := findProgSecDef(section)
	switch {
	case def != nil:
		return def.sec
	case h != nil && h.isFallback():
		return "fallback"
	case h != nil:
		return "custom:" + *h.sec
	}
	return ""
}

// TestFindProgSecDef checks the search order: section handlers in
// registration order, then the table, then the fallback handler. A
// handler for a table prefix takes the sections from the table, and the
// fallback handler gets only what nothing else matches.
func TestFindProgSecDef(t *testing.T) {
	plus := registerHandler(t, new("gobpfgo_find+"), BPF_PROG_TYPE_KPROBE, 0, nil)
	registerHandler(t, new("gobpfgo_find"), BPF_PROG_TYPE_TRACEPOINT, 0, nil)
	registerHandler(t, new("kprobe/"), BPF_PROG_TYPE_TRACEPOINT, 0, nil)
	registerHandler(t, nil, BPF_PROG_TYPE_TRACEPOINT, 0, nil)

	tests := []struct{ section, want string }{
		{"gobpfgo_find", "custom:gobpfgo_find+"},
		{"gobpfgo_find/x", "custom:gobpfgo_find+"},
		{"kprobe/do_sys_openat2", "custom:kprobe/"},
		{"kprobe", "kprobe+"},
		{"xdp", "xdp"},
		{"gobpfgo_findx", "fallback"},
	}
	for _, tt := range tests {
		if got := findDefName(tt.section); got != tt.want {
			t.Errorf("%q matched %q, want %q", tt.section, got, tt.want)
		}
	}

	mustSucceed(t, "unregister plus", LibbpfUnregisterProgHandler(plus))
	if got := findDefName("gobpfgo_find"); got != "custom:gobpfgo_find" {
		t.Errorf("after unregistering the plus handler: %q, want the exact handler", got)
	}
	if got := findDefName("gobpfgo_find/x"); got != "fallback" {
		t.Errorf("gobpfgo_find/x after unregistering the plus handler: %q, want the fallback handler", got)
	}
}

// TestLibbpfRegisterProgHandlerIDs checks that ids follow each other and
// are not reused after an unregister, that a second fallback handler is
// EBUSY and takes no id, that the last id is E2BIG, and that nil options
// register a handler without callbacks.
func TestLibbpfRegisterProgHandlerIDs(t *testing.T) {
	first := registerHandler(t, new("gobpfgo_ids"), BPF_PROG_TYPE_KPROBE, 0, nil)
	mustSucceed(t, "unregister", LibbpfUnregisterProgHandler(first))
	fallback := registerHandler(t, nil, BPF_PROG_TYPE_KPROBE, 0, nil)
	if fallback != first+1 {
		t.Errorf("id after an unregister = %d, want %d", fallback, first+1)
	}

	id, err := LibbpfRegisterProgHandler(nil, BPF_PROG_TYPE_XDP, 0, nil)
	checkProgramError(t, err, "libbpf_register_prog_handler", unix.EBUSY)
	if id != 0 {
		t.Errorf("id of a refused registration = %d, want 0", id)
	}
	if next := registerHandler(t, new("gobpfgo_ids"), BPF_PROG_TYPE_KPROBE, 0, nil); next != fallback+1 {
		t.Errorf("id after a refused registration = %d, want %d", next, fallback+1)
	}

	progHandlers.mu.Lock()
	saved := progHandlers.lastID
	progHandlers.lastID = math.MaxInt32
	progHandlers.mu.Unlock()
	t.Cleanup(func() {
		progHandlers.mu.Lock()
		progHandlers.lastID = saved
		progHandlers.mu.Unlock()
	})
	_, err = LibbpfRegisterProgHandler(new("gobpfgo_ids"), BPF_PROG_TYPE_KPROBE, 0, nil)
	checkProgramError(t, err, "libbpf_register_prog_handler", unix.E2BIG)
}

// TestLibbpfUnregisterProgHandlerRefusals checks EINVAL for ids of 0 and
// less and ENOENT for an id no handler has, such as one unregistered.
func TestLibbpfUnregisterProgHandlerRefusals(t *testing.T) {
	const op = "libbpf_unregister_prog_handler"

	checkProgramError(t, LibbpfUnregisterProgHandler(0), op, unix.EINVAL)
	checkProgramError(t, LibbpfUnregisterProgHandler(-1), op, unix.EINVAL)
	checkProgramError(t, LibbpfUnregisterProgHandler(math.MaxInt32), op, unix.ENOENT)
	id := registerHandler(t, nil, BPF_PROG_TYPE_KPROBE, 0, nil)
	mustSucceed(t, "unregister", LibbpfUnregisterProgHandler(id))
	checkProgramError(t, LibbpfUnregisterProgHandler(id), op, unix.ENOENT)
}

// openPhObject opens prog_handlers.bpf.o and closes it when the test ends.
func openPhObject(t *testing.T) *BpfObject {
	t.Helper()

	obj, err := BpfObjectOpenFile(progsDir+"/"+phObject, nil)
	if err != nil {
		t.Fatalf("open %s: %v", phObject, err)
	}
	t.Cleanup(func() { BpfObjectClose(obj) })
	return obj
}

// fakeLoaded gives p a descriptor no process has, so BpfProgramAttach gets
// past its descriptor check, until the test ends.
func fakeLoaded(t *testing.T, p *BpfProgram) {
	t.Helper()

	p.fd = fakeLoadedFD
	t.Cleanup(func() { p.fd = -1 })
}

// attachReturning is a ProgAttachFn that returns err and records the
// cookie it was called with in *cookie.
func attachReturning(err error, cookie *int64) LibbpfProgAttachFn {
	return func(_ *BpfProgram, c int64) (*BpfLink, error) {
		*cookie = c
		return nil, err
	}
}

// TestProgHandlerCopiedAfterUnregister opens the object under a section
// handler and unregisters it: the program keeps its copy, so its attach
// still runs the handler's callback with its cookie, and a handler
// registered for the section later does not replace it. Options changed
// after the registration change nothing.
func TestProgHandlerCopiedAfterUnregister(t *testing.T) {
	errCopied, errLater := errors.New("copied handler"), errors.New("later handler")
	var cookie int64
	opts := &LibbpfProgHandlerOpts{Cookie: 7, ProgAttachFn: attachReturning(errCopied, &cookie)}
	id := registerHandler(t, new(phSlashSec), BPF_PROG_TYPE_TRACEPOINT, 0, opts)
	opts.Cookie, opts.ProgAttachFn = 8, attachReturning(errLater, &cookie)

	obj := openPhObject(t)
	mustSucceed(t, "unregister", LibbpfUnregisterProgHandler(id))
	registerHandler(t, new(phSlashSec), BPF_PROG_TYPE_KPROBE, 0, opts)
	p := findProgram(t, obj, phSlashProg)
	fakeLoaded(t, p)

	if _, err := BpfProgramAttach(p); !errors.Is(err, errCopied) || cookie != 7 {
		t.Errorf("attach = %v with cookie %d, want the copied handler's error and cookie 7", err, cookie)
	}
	if BpfProgramTypeOf(p) != BPF_PROG_TYPE_TRACEPOINT {
		t.Errorf("type = %d, want the copied handler's tracepoint type", BpfProgramTypeOf(p))
	}
}

// TestProgHandlerFallbackFollows opens the object under a fallback handler:
// once it is unregistered the program has no attach, EOPNOTSUPP, and a new
// fallback handler serves it, as libbpf's single fallback slot does.
// BpfProgramSetType keeps the fallback handler.
func TestProgHandlerFallbackFollows(t *testing.T) {
	errFirst, errSecond := errors.New("first fallback"), errors.New("second fallback")
	var cookie int64
	first := registerHandler(t, nil, BPF_PROG_TYPE_TRACEPOINT, 0, &LibbpfProgHandlerOpts{Cookie: 1, ProgAttachFn: attachReturning(errFirst, &cookie)})
	p := findProgram(t, openPhObject(t), phOtherProg)
	fakeLoaded(t, p)

	if _, err := BpfProgramAttach(p); !errors.Is(err, errFirst) || cookie != 1 {
		t.Errorf("attach = %v with cookie %d, want the first fallback's", err, cookie)
	}
	mustSucceed(t, "unregister", LibbpfUnregisterProgHandler(first))
	link, err := BpfProgramAttach(p)
	checkAttachError(t, link, err, "bpf_program__attach", unix.EOPNOTSUPP)

	registerHandler(t, nil, BPF_PROG_TYPE_KPROBE, 0, &LibbpfProgHandlerOpts{Cookie: 2, ProgAttachFn: attachReturning(errSecond, &cookie)})
	mustSucceed(t, "set type", BpfProgramSetType(p, BPF_PROG_TYPE_KPROBE))
	if _, err := BpfProgramAttach(p); !errors.Is(err, errSecond) || cookie != 2 {
		t.Errorf("attach = %v with cookie %d, want the second fallback's", err, cookie)
	}
}

// TestBpfProgramAttachUnloadedOrder checks that the automatic attach looks
// up the attach before it checks the descriptor: EOPNOTSUPP for an
// unloaded program in a table section without an automatic attach and for
// a handler without a ProgAttachFn, EINVAL for one with an attach, whose
// callback does not run.
func TestBpfProgramAttachUnloadedOrder(t *testing.T) {
	var cookie int64
	registerHandler(t, new(phSlashSec), BPF_PROG_TYPE_TRACEPOINT, 0, &LibbpfProgHandlerOpts{Cookie: 3, ProgAttachFn: attachReturning(nil, &cookie)})
	registerHandler(t, new(phXdpSec), BPF_PROG_TYPE_XDP, BPF_XDP, nil)
	obj := openPhObject(t)

	link, err := BpfProgramAttach(findProgram(t, obj, phXdpProg))
	checkAttachError(t, link, err, "bpf_program__attach", unix.EOPNOTSUPP)
	link, err = BpfProgramAttach(findProgram(t, obj, phSlashProg))
	checkAttachError(t, link, err, "bpf_program__attach", unix.EINVAL)
	if cookie != 0 {
		t.Errorf("the attach callback ran for an unloaded program, cookie %d", cookie)
	}
	link, err = BpfProgramAttach(findProgram(t, openProg(t, "xdp.bpf.o"), "xdp_pass"))
	checkAttachError(t, link, err, "bpf_program__attach", unix.EOPNOTSUPP)
}

// TestProgHandlerSetupError checks the open error of a failed ProgSetupFn:
// the errno and libbpf's message for an errno, EINVAL and the error's text
// after libbpf's message for another error. A program the callback kept
// belongs to a closed object afterwards.
func TestProgHandlerSetupError(t *testing.T) {
	var kept *BpfProgram
	fail := func(err error) LibbpfProgSetupFn {
		return func(p *BpfProgram, _ int64) error {
			kept = p
			return err
		}
	}
	for _, tt := range []struct {
		err   error
		errno unix.Errno
		log   string
	}{
		{unix.EDOM, unix.EDOM, "prog 'handler_xdp': failed to initialize: -EDOM"},
		{errors.New("boom"), unix.EINVAL, "prog 'handler_xdp': failed to initialize: -EINVAL: boom"},
	} {
		id := registerHandler(t, new(phXdpSec), BPF_PROG_TYPE_XDP, BPF_XDP, &LibbpfProgHandlerOpts{ProgSetupFn: fail(tt.err)})
		obj, err := BpfObjectOpenFile(progsDir+"/"+phObject, nil)
		var e *Error
		if obj != nil || !errors.As(err, &e) || e.Op != "bpf_object__open" || e.Errno != tt.errno || e.Log != tt.log {
			t.Errorf("open = %v, %v; want bpf_object__open %v with %q", obj, err, tt.errno, tt.log)
		}
		checkProgramError(t, BpfProgramSetType(kept, BPF_PROG_TYPE_KPROBE), "bpf_program__set_type", unix.EINVAL)
		mustSucceed(t, "unregister", LibbpfUnregisterProgHandler(id))
	}
}

// TestProgHandlerSetupRegisters registers, from the ProgSetupFn of
// handler_exact, a handler for the section of handler_slash, which comes
// after it: the open looks each program's definition up when it reaches
// the program, so handler_slash matches the new handler, and the callback
// can use the registry without a deadlock.
func TestProgHandlerSetupRegisters(t *testing.T) {
	var late int
	setup := func(*BpfProgram, int64) error {
		id, err := LibbpfRegisterProgHandler(new(phSlashSec), BPF_PROG_TYPE_KPROBE, 0, nil)
		late = id
		return err
	}
	registerHandler(t, new(phExactSec), BPF_PROG_TYPE_TRACEPOINT, 0, &LibbpfProgHandlerOpts{ProgSetupFn: setup})
	t.Cleanup(func() { _ = LibbpfUnregisterProgHandler(late) })

	obj := openPhObject(t)
	if got := BpfProgramTypeOf(findProgram(t, obj, phSlashProg)); got != BPF_PROG_TYPE_KPROBE {
		t.Errorf("handler_slash type = %d, want the late handler's kprobe type", got)
	}
}

// TestProgHandlerSetupSeesOpenOpts checks that a ProgSetupFn sees the
// program with the open's kernel log level, and that a level it sets
// stays after the open.
func TestProgHandlerSetupSeesOpenOpts(t *testing.T) {
	var seen uint32
	setup := func(p *BpfProgram, _ int64) error {
		seen = BpfProgramLogLevel(p)
		return BpfProgramSetLogLevel(p, 1)
	}
	registerHandler(t, new(phXdpSec), BPF_PROG_TYPE_XDP, BPF_XDP, &LibbpfProgHandlerOpts{ProgSetupFn: setup})
	opts := NewBpfObjectOpenOpts()
	opts.KernelLogLevel = 2
	obj := openProgOpts(t, phObject, opts)

	if got := BpfProgramLogLevel(findProgram(t, obj, phXdpProg)); seen != 2 || got != 1 {
		t.Errorf("setup saw log level %d and the open left %d, want 2 and 1", seen, got)
	}
}

// TestProgHandlerSubprogramsUnmatched opens an object with .text
// subprograms under a fallback handler: the subprograms match nothing, so
// the setup callback runs only for the programs and they keep the zero
// type.
func TestProgHandlerSubprogramsUnmatched(t *testing.T) {
	var names []string
	setup := func(p *BpfProgram, _ int64) error {
		names = append(names, BpfProgramName(p))
		return nil
	}
	registerHandler(t, nil, BPF_PROG_TYPE_KPROBE, 0, &LibbpfProgHandlerOpts{ProgSetupFn: setup})
	obj := openProg(t, "subprog.bpf.o")

	subprogs := 0
	for _, p := range obj.programs {
		if !progIsSubprog(obj, p) {
			continue
		}
		subprogs++
		if slices.Contains(names, p.name) || p.progType != BPF_PROG_TYPE_UNSPEC {
			t.Errorf("subprogram %s matched the fallback handler: type %d", p.name, p.progType)
		}
	}
	if subprogs == 0 {
		t.Fatalf("subprog.bpf.o has no subprograms")
	}
}

// TestProgHandlerRegistryConcurrent registers and unregisters handlers for
// "gobpfgo_handler+" from several goroutines while others open the fixture,
// whose handler_exact the handler matches: every id is different, each
// open sees handler_exact either unmatched or with the handler's type, and
// the registry ends as it started.
func TestProgHandlerRegistryConcurrent(t *testing.T) {
	const workers, rounds = 4, 50

	var mu sync.Mutex
	ids := make(map[int]bool)
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for range rounds {
				id, err := LibbpfRegisterProgHandler(new(phPlusSec), BPF_PROG_TYPE_KPROBE, 0, nil)
				if err != nil {
					t.Errorf("register: %v", err)
					return
				}
				mu.Lock()
				if ids[id] {
					t.Errorf("id %d handed out twice", id)
				}
				ids[id] = true
				mu.Unlock()
				if err := LibbpfUnregisterProgHandler(id); err != nil {
					t.Errorf("unregister %d: %v", id, err)
				}
			}
		})
		wg.Go(func() {
			for range rounds / 10 {
				obj, err := BpfObjectOpenFile(progsDir+"/"+phObject, nil)
				if err != nil {
					t.Errorf("open: %v", err)
					return
				}
				if typ := BpfProgramTypeOf(BpfObjectFindProgramByName(obj, phExactProg)); typ != BPF_PROG_TYPE_UNSPEC && typ != BPF_PROG_TYPE_KPROBE {
					t.Errorf("handler_exact type %d, want unmatched or the handler's kprobe type", typ)
				}
				BpfObjectClose(obj)
			}
		})
	}
	wg.Wait()

	progHandlers.mu.Lock()
	defer progHandlers.mu.Unlock()
	for _, h := range progHandlers.custom {
		if *h.sec == phPlusSec {
			t.Errorf("handler %d still registered", h.id)
		}
	}
}

// TestProgLoadOptsRoundTrip checks that the settings a ProgPrepareLoadFn
// receives are the attributes' and the fd array's, and that what it
// leaves is written back, the fd array included.
func TestProgLoadOptsRoundTrip(t *testing.T) {
	attr := &sys.ProgLoadAttr{
		ProgType: uint32(BPF_PROG_TYPE_XDP), ProgFlags: BPF_F_XDP_HAS_FRAGS, ProgIfindex: 3, KernVersion: 0x60c00,
		ExpectedAttachType: uint32(BPF_XDP), AttachBtfID: 4, AttachProgFD: 5, FdArrayCnt: 2,
	}
	opts := progLoadOptsOf(attr, fdsBytes([]int{7, 8}), 1, nil, 0)
	want := BpfProgLoadOpts{
		AttachProgFD: 5, ProgFlags: BPF_F_XDP_HAS_FRAGS, ProgIfindex: 3, KernVersion: 0x60c00,
		ExpectedAttachType: BPF_XDP, AttachBtfID: 4, FdArray: []int{7, 8}, FdArrayCnt: 2, LogLevel: 1,
	}
	if !equalLoadOpts(*opts, want) {
		t.Errorf("opts = %+v, want %+v", *opts, want)
	}

	opts.ExpectedAttachType, opts.AttachBtfObjFD, opts.FdArray, opts.FdArrayCnt = BPF_XDP_DEVMAP, 9, []int{1}, 1
	fdArray := setProgLoadAttr(attr, opts)
	if attr.ExpectedAttachType != uint32(BPF_XDP_DEVMAP) || attr.AttachBtfObjFD != 9 || attr.FdArrayCnt != 1 || string(fdArray) != string(fdsBytes([]int{1})) {
		t.Errorf("attr after the callback = %+v with fd array %x", *attr, fdArray)
	}
	opts.FdArray = nil
	if fdArray := setProgLoadAttr(attr, opts); fdArray != nil {
		t.Errorf("empty fd array sent as %x, want none", fdArray)
	}
}

// equalLoadOpts compares the settings of a and b that a load sends.
func equalLoadOpts(a, b BpfProgLoadOpts) bool {
	return a.AttachProgFD == b.AttachProgFD && a.ProgFlags == b.ProgFlags && a.ProgIfindex == b.ProgIfindex &&
		a.KernVersion == b.KernVersion && a.ExpectedAttachType == b.ExpectedAttachType &&
		a.AttachBtfID == b.AttachBtfID && a.AttachBtfObjFD == b.AttachBtfObjFD &&
		slices.Equal(a.FdArray, b.FdArray) && a.FdArrayCnt == b.FdArrayCnt &&
		a.LogLevel == b.LogLevel && a.LogSize == b.LogSize && (a.LogBuf == nil) == (b.LogBuf == nil)
}

// TestHandlerError checks the error a failed callback becomes.
func TestHandlerError(t *testing.T) {
	err := handlerError("bpf_object__load", &Error{Op: "inner", Errno: unix.EPERM}, "prog '%s': failed", "p")
	var e *Error
	if !errors.As(err, &e) || e.Errno != unix.EPERM || !strings.HasPrefix(e.Log, "prog 'p': failed: -EPERM: ") {
		t.Errorf("wrapped errno: %+v", err)
	}
}

// TestProgHandlerSetupRetypes calls BpfProgramSetType from the ProgSetupFn
// of a section handler, which drops the handler, so the unloaded program
// has no attach, EOPNOTSUPP, and from the fallback handler's, which the
// program keeps, so its unloaded attach is EINVAL.
func TestProgHandlerSetupRetypes(t *testing.T) {
	var cookie int64
	retype := func(p *BpfProgram, _ int64) error { return BpfProgramSetType(p, BPF_PROG_TYPE_KPROBE) }
	registerHandler(t, new(phExactSec), BPF_PROG_TYPE_TRACEPOINT, 0, &LibbpfProgHandlerOpts{ProgSetupFn: retype, ProgAttachFn: attachReturning(nil, &cookie)})
	registerHandler(t, nil, BPF_PROG_TYPE_TRACEPOINT, 0, &LibbpfProgHandlerOpts{ProgSetupFn: retype, ProgAttachFn: attachReturning(nil, &cookie)})
	obj := openPhObject(t)

	exact, other := findProgram(t, obj, phExactProg), findProgram(t, obj, phOtherProg)
	if exact.handler != nil || BpfProgramTypeOf(exact) != BPF_PROG_TYPE_KPROBE {
		t.Errorf("handler_exact: handler %v, type %d; want none and kprobe", exact.handler, BpfProgramTypeOf(exact))
	}
	link, err := BpfProgramAttach(exact)
	checkAttachError(t, link, err, "bpf_program__attach", unix.EOPNOTSUPP)
	link, err = BpfProgramAttach(other)
	checkAttachError(t, link, err, "bpf_program__attach", unix.EINVAL)
}

// TestCheckLoadFdArrayKfuncSlot checks that an fd array the prepare
// callback leaves without the slot a kernel function call names is
// EINVAL, and one that has the slot passes.
func TestCheckLoadFdArrayKfuncSlot(t *testing.T) {
	var insns []byte
	for _, insn := range []bpfInsn{{Code: bpfJmpCall, Src: bpfPseudoKfuncCall, Off: 2, Imm: 1}, {Code: bpfJMP | bpfExit}} {
		buf := make([]byte, bpfInsnLength)
		encodeBpfInsn(buf, insn)
		insns = append(insns, buf...)
	}
	p := &BpfProgram{name: "kfunc"}
	code := &progCode{prog: p, insns: insns}
	attr := &sys.ProgLoadAttr{}

	err := checkLoadFdArray("bpf_object__load", p, attr, code, fdsBytes([]int{0, 5}))
	checkProgramError(t, err, "bpf_object__load", unix.EINVAL)
	mustSucceed(t, "slot 2 of 3", checkLoadFdArray("bpf_object__load", p, attr, code, fdsBytes([]int{0, 5, 6})))
}

// TestRefreshProgLoadAttr checks that the attributes take the program's
// type and instructions as a ProgPrepareLoadFn left them.
func TestRefreshProgLoadAttr(t *testing.T) {
	p := &BpfProgram{progType: BPF_PROG_TYPE_XDP, insns: make([]byte, 3*bpfInsnLength)}
	code := &progCode{prog: p, insns: make([]byte, bpfInsnLength)}
	attr := &sys.ProgLoadAttr{ProgType: uint32(BPF_PROG_TYPE_SOCKET_FILTER), InsnCnt: 1}

	refreshProgLoadAttr(attr, code, p)
	if attr.ProgType != uint32(BPF_PROG_TYPE_XDP) || attr.InsnCnt != 3 || len(code.insns) != 3*bpfInsnLength {
		t.Errorf("attributes type %d with %d instructions, code %d bytes; want XDP, 3 and %d", attr.ProgType, attr.InsnCnt, len(code.insns), 3*bpfInsnLength)
	}
}

// TestCallbackErrno0 checks that a callback returning errno 0, a non-nil
// error, fails with EINVAL.
func TestCallbackErrno0(t *testing.T) {
	if e := callbackError("op", unix.Errno(0)); e.Errno != unix.EINVAL || e.Log != "" {
		t.Errorf("errno 0 = %+v, want EINVAL without text", e)
	}
}
