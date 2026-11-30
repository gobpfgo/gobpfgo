// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf.c
// libbpf-source: src/libbpf.h
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: libbpf_register_prog_handler, libbpf_unregister_prog_handler, struct libbpf_prog_handler_opts, libbpf_prog_setup_fn_t, libbpf_prog_prepare_load_fn_t, libbpf_prog_attach_fn_t, find_sec_def, custom_sec_defs, custom_fallback_def, bpf_object_load_prog

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"fmt"
	"math"
	"slices"
	"sync"

	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// LibbpfProgSetupFn is called by the open for each program whose section a
// custom handler matched, in program order, once the program has the
// handler's program type and expected attach type and before the open
// collects the struct_ops relocations, which check the type. It may change
// the program with the BpfProgramSet* setters, such as
// BpfProgramSetExpectedAttachType, BpfProgramSetFlags,
// BpfProgramSetAutoload or BpfProgramSetLogLevel; the program's object is
// open, and the object handle is not returned before the open succeeds. A
// non-nil error fails the open, as LibbpfRegisterProgHandler describes.
//
// BpfProgramSetType with another type drops a section handler from the
// program, so the load runs no ProgPrepareLoadFn and BpfProgramAttach
// returns EOPNOTSUPP for it, as in libbpf. A handler that serves programs
// of several types should be the fallback handler, which the program keeps
// whatever its type, or register one handler per type.
type LibbpfProgSetupFn func(prog *BpfProgram, cookie int64) error

// LibbpfProgPrepareLoadFn is called right before the system call of a load
// of a program a custom handler matched, with the settings that load is
// about to send, which it may change. A non-nil error fails the load, as
// LibbpfRegisterProgHandler describes. The program's type and instructions
// are read after it returns, so it may also change them with
// BpfProgramSetType and BpfProgramSetInsns, which refuse with EBUSY once
// the object is loaded, as for a BpfProgramLoad or BpfProgramClone after
// BpfObjectLoad.
//
// In BpfObjectLoad and BpfProgramLoad, opts holds the program's flags,
// expected attach type, attach program, attach BTF id and attach BTF
// object, the object's kernel version and fd array, with the object's
// arena bound to it, no interface, the program's log level and no log
// buffer. Every change is sent except one to the log fields: the load asks
// for the log at the level the program had when the load started, even
// after BpfProgramSetLogLevel from the callback, in the buffer
// BpfProgramSetLogBuf or the open gave, read when the load asks, as
// libbpf's does. A program a handler matched has no section step before
// the callback, so no attach target is looked up from its section name.
//
// In BpfProgramClone, opts holds the clone's settings, as BpfProgramClone
// describes, with the caller's log, except that ExpectedAttachType,
// AttachBtfID and AttachBtfObjFD hold the program's. Every change is sent,
// the log's included, but a nonzero ExpectedAttachType, AttachBtfID or
// AttachBtfObjFD the caller gave replaces what the callback set.
//
// In both an fd array shorter than FdArrayCnt or than the slots the
// program's kernel function calls name fails the load with EINVAL, where
// libbpf lets the kernel read past it.
type LibbpfProgPrepareLoadFn func(prog *BpfProgram, opts *BpfProgLoadOpts, cookie int64) error

// LibbpfProgAttachFn attaches a loaded program a custom handler matched, for
// BpfProgramAttach. It returns the link, or nil and nil when the program
// has no automatic attach, which BpfProgramAttach reports as EOPNOTSUPP, or
// nil and the error, which BpfProgramAttach returns as it is. A link
// returned with an error is not used or destroyed.
type LibbpfProgAttachFn func(prog *BpfProgram, cookie int64) (*BpfLink, error)

// LibbpfProgHandlerOpts are the optional cookie and callbacks of a custom
// section handler. A nil callback is skipped.
type LibbpfProgHandlerOpts struct {
	// Cookie is passed to every callback, so one set of callbacks can
	// serve several handlers and tell them apart.
	Cookie int64

	// ProgSetupFn runs at open, ProgPrepareLoadFn at each load and
	// ProgAttachFn in BpfProgramAttach; see their types.
	ProgSetupFn       LibbpfProgSetupFn
	ProgPrepareLoadFn LibbpfProgPrepareLoadFn
	ProgAttachFn      LibbpfProgAttachFn
}

// progHandler is a registered custom handler, with its own copy of the
// options. It never changes after the registration, so a program keeps a
// pointer to it as its copy of the handler.
type progHandler struct {
	id         int
	sec        *string
	progType   BpfProgType
	attachType BpfAttachType
	opts       LibbpfProgHandlerOpts
}

// isFallback reports whether h was registered without a section.
func (h *progHandler) isFallback() bool {
	return h.sec == nil
}

// progHandlers is the process-wide registry: the section handlers in
// registration order, the fallback handler or nil, and the last id handed
// out. mu guards it; no callback runs under it, so a callback may register
// and unregister handlers.
var progHandlers struct {
	mu       sync.Mutex
	custom   []*progHandler
	fallback *progHandler
	lastID   int
}

// LibbpfRegisterProgHandler registers a custom handler for the program
// sections sec names and returns its id, which LibbpfUnregisterProgHandler
// takes. A program whose section the handler matches opens with progType
// and expAttachType, and opts gives the callbacks that set the program up
// at open, adjust its load and attach it; nil opts is valid and has none.
// The handler and opts are copied, so changing opts afterwards changes
// nothing.
//
// sec matches sections as libbpf's table does: "abc" matches only the
// section "abc", "abc/" every section that starts with it, such as
// "abc/x", and "abc+" both "abc" and every section that starts with
// "abc/". An empty sec matches only an empty section name. Section
// handlers match before libbpf's SEC table, in the order they were
// registered, so one can take over sections the table has, such as "tp/"
// or "perf_event/LLC-load-misses". A nil sec registers the fallback
// handler, which matches
// every program that neither a section handler nor the table matches;
// there is at most one. Subprograms match nothing.
//
// The match happens at open, and a program keeps the handler it matched:
// unregistering a section handler later leaves the programs already opened
// with their copy, so they still load and attach through it. A program
// that matched the fallback handler uses whichever fallback handler is
// registered when it loads or attaches, as libbpf's single fallback slot
// does, and none after the fallback handler is unregistered.
//
// A ProgSetupFn error fails the open with the bpf_object__open op, a
// ProgPrepareLoadFn error fails the load with the bpf_object__load op, or
// bpf_program__load or bpf_program__clone, and both carry the errno the
// error is or wraps, EINVAL for an error without one or for errno 0. The
// open and the loads put libbpf's message in Error.Log, followed by the
// error's text unless it is a bare errno; the clone, for which libbpf
// prints nothing, puts only that text there. Callbacks run on the
// goroutine that opens, loads or attaches, without any registry lock held.
//
// Registration and every use of the registry are safe for concurrent use,
// but the registry is process-wide: a handler applies to every object any
// goroutine opens while it is registered.
//
// Ids start at 1 and are never reused. It returns 0 and E2BIG once the
// last id was math.MaxInt32, libbpf's INT_MAX, and EBUSY for a nil sec
// while a fallback handler is registered.
func LibbpfRegisterProgHandler(sec *string, progType BpfProgType, expAttachType BpfAttachType, opts *LibbpfProgHandlerOpts) (int, error) {
	const op = "libbpf_register_prog_handler"

	h := &progHandler{progType: progType, attachType: expAttachType}
	if sec != nil {
		name := *sec
		h.sec = &name
	}
	if opts != nil {
		h.opts = *opts
	}

	progHandlers.mu.Lock()
	defer progHandlers.mu.Unlock()
	if progHandlers.lastID == math.MaxInt32 {
		return 0, &Error{Op: op, Errno: unix.E2BIG, Log: "no handler id left"}
	}
	if h.isFallback() && progHandlers.fallback != nil {
		return 0, &Error{Op: op, Errno: unix.EBUSY, Log: "a fallback handler is already registered"}
	}
	progHandlers.lastID++
	h.id = progHandlers.lastID
	if h.isFallback() {
		progHandlers.fallback = h
	} else {
		progHandlers.custom = append(progHandlers.custom, h)
	}
	return h.id, nil
}

// LibbpfUnregisterProgHandler unregisters the handler with id handlerID,
// which LibbpfRegisterProgHandler returned, so objects opened afterwards no
// longer match it. Programs opened before keep a section handler, while
// programs that matched the fallback handler are left without one, as
// LibbpfRegisterProgHandler describes. It returns EINVAL for an id of 0 or
// less and ENOENT for an id no registered handler has, such as one already
// unregistered.
func LibbpfUnregisterProgHandler(handlerID int) error {
	const op = "libbpf_unregister_prog_handler"

	if handlerID <= 0 {
		return &Error{Op: op, Errno: unix.EINVAL}
	}
	progHandlers.mu.Lock()
	defer progHandlers.mu.Unlock()
	if fb := progHandlers.fallback; fb != nil && fb.id == handlerID {
		progHandlers.fallback = nil
		return nil
	}
	i := slices.IndexFunc(progHandlers.custom, func(h *progHandler) bool { return h.id == handlerID })
	if i < 0 {
		return &Error{Op: op, Errno: unix.ENOENT, Log: fmt.Sprintf("no handler with id %d", handlerID)}
	}
	progHandlers.custom = slices.Delete(progHandlers.custom, i, i+1)
	return nil
}

// findProgSecDef returns the definition of a program in section: the first
// section handler that matches it, in registration order, or else the
// first entry of the SEC table that does, or else the fallback handler, or
// neither.
func findProgSecDef(section string) (*secDef, *progHandler) {
	progHandlers.mu.Lock()
	defer progHandlers.mu.Unlock()
	for _, h := range progHandlers.custom {
		if secMatches(*h.sec, section) {
			return nil, h
		}
	}
	if d, ok := findSecDef(section); ok {
		return &d, nil
	}
	return nil, progHandlers.fallback
}

// progHandlerOf returns the handler whose callbacks serve p now: the
// section handler it matched at open, or, for a program that matched the
// fallback handler, the fallback handler registered now, nil when none is.
// It returns nil for a program without a handler.
func progHandlerOf(p *BpfProgram) *progHandler {
	h := p.handler
	if h == nil || !h.isFallback() {
		return h
	}
	progHandlers.mu.Lock()
	defer progHandlers.mu.Unlock()
	return progHandlers.fallback
}

// setupProg runs the ProgSetupFn of h, the handler p matched at open, if
// it has one, and returns its error with libbpf's message.
func setupProg(p *BpfProgram, h *progHandler) error {
	if h.opts.ProgSetupFn == nil {
		return nil
	}
	if err := h.opts.ProgSetupFn(p, h.opts.Cookie); err != nil {
		return handlerError("bpf_object__open", err, "prog '%s': failed to initialize", p.name)
	}
	return nil
}

// prepareLoadAttr runs the ProgPrepareLoadFn of p's handler, if any, on
// attr and fdArray, the settings of a BpfObjectLoad or BpfProgramLoad of
// code, and returns the fd array to send, as LibbpfProgPrepareLoadFn
// describes. Without a callback it returns fdArray.
func prepareLoadAttr(p *BpfProgram, code *progCode, attr *sys.ProgLoadAttr, fdArray []byte) ([]byte, error) {
	const op = "bpf_object__load"

	h := progHandlerOf(p)
	if h == nil || h.opts.ProgPrepareLoadFn == nil {
		return fdArray, nil
	}
	opts := progLoadOptsOf(attr, fdArray, p.logLevel, nil, 0)
	if err := h.opts.ProgPrepareLoadFn(p, opts, h.opts.Cookie); err != nil {
		return nil, handlerError(op, err, "prog '%s': failed to prepare load attributes", p.name)
	}
	fdArray = setProgLoadAttr(attr, opts)
	refreshProgLoadAttr(attr, code, p)
	if err := checkLoadFdArray(op, p, attr, code, fdArray); err != nil {
		return nil, err
	}
	return fdArray, nil
}

// refreshProgLoadAttr gives attr and code the type and instructions p has
// after a ProgPrepareLoadFn, which may have changed them; the load sends
// them as they are then, as libbpf reads them from the program.
func refreshProgLoadAttr(attr *sys.ProgLoadAttr, code *progCode, p *BpfProgram) {
	attr.ProgType = uint32(p.progType)
	code.insns = p.insns
	attr.InsnCnt = uint32(len(code.insns) / bpfInsnLength)
}

// handlerAttachFn returns the automatic attach of p's handler, nil when the
// handler has no ProgAttachFn or p matched the fallback handler and none is
// registered now.
func handlerAttachFn(p *BpfProgram) func(*BpfProgram) (*BpfLink, error) {
	h := progHandlerOf(p)
	if h == nil || h.opts.ProgAttachFn == nil {
		return nil
	}
	return func(prog *BpfProgram) (*BpfLink, error) {
		return h.opts.ProgAttachFn(prog, h.opts.Cookie)
	}
}

// handlerError returns the error of op when a custom handler's callback
// failed with err, as callbackError gives it, with libbpf's message before
// the text: the formatted text followed by ": " and the errno as
// libbpf_errstr names it.
func handlerError(op string, err error, format string, args ...any) error {
	e := callbackError(op, err)
	msg := fmt.Sprintf(format, args...) + ": " + libbpfErrstr(e.Errno)
	if e.Log != "" {
		msg += ": " + e.Log
	}
	e.Log = msg
	return e
}

// callbackError returns the error of op when a custom handler's callback
// failed with err: the errno err is or wraps, EINVAL for an error without
// one or for errno 0, and in Log the error's text unless it is a bare
// errno, as libbpf's callbacks return.
func callbackError(op string, err error) *Error {
	errno := errnoFromError(err)
	if errno == 0 {
		errno = unix.EINVAL
	}
	e := &Error{Op: op, Errno: errno}
	if _, bare := err.(unix.Errno); !bare {
		e.Log = err.Error()
	}
	return e
}
