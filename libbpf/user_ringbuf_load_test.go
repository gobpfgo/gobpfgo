// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	"github.com/gobpfgo/gobpfgo/internal/mmap"
	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

const userRingObject = "user_ringbuf.bpf.o"

// The offsets clang gave the fixture's globals, as the oracle has them:
// drain_flags and stop_after in .data, drains, drain_ret and received_cnt
// in .bss.
const (
	userRingDataSize       = 12
	userRingDataFlags      = 0
	userRingDataStopAfter  = 8
	userRingBssSize        = 20
	userRingBssDrains      = 0
	userRingBssDrainRet    = 8
	userRingBssReceivedCnt = 16
)

const (
	// userRingRecordHead is how many bytes of a record the program keeps.
	userRingRecordHead = 64
	// userRingClosedFD is where the closed-descriptor case duplicates a
	// descriptor to before it closes it, above any the test holds.
	userRingClosedFD = 1000
	// bpfRbNoWakeup is BPF_RB_NO_WAKEUP from linux/bpf.h.
	bpfRbNoWakeup = 1
)

type userRingFixture struct {
	New      []userRingNewCase `json:"new"`
	RingSize uint32            `json:"ring_size"`
	Steps    []userRingStep    `json:"steps"`
	Drains   uint32            `json:"drains"`
	Received []userRingRecord  `json:"received"`
}

type userRingNewCase struct {
	Case    string `json:"case"`
	Errno   int32  `json:"errno"`
	Warning string `json:"warning"`
}

// userRingStep is one step of the oracle's script and its outcome: the
// errno of a reservation, the drain's return value, the producer and
// consumer positions after the step and the header of the step's record.
type userRingStep struct {
	Op        string `json:"op"`
	ID        int    `json:"id"`
	Size      uint32 `json:"size"`
	TimeoutMS int    `json:"timeout_ms"`
	Waited    *bool  `json:"waited"`
	Flags     uint64 `json:"flags"`
	StopAfter uint32 `json:"stop_after"`
	Errno     int32  `json:"errno"`
	Ret       int64  `json:"ret"`
	Prod      uint64 `json:"prod"`
	Cons      uint64 `json:"cons"`
	Header    string `json:"header"`
}

type userRingRecord struct {
	Size  uint32 `json:"size"`
	Drain uint32 `json:"drain"`
	Head  string `json:"head"`
}

// skipWithoutUserRingbuf skips the test on a kernel without user ring
// buffers, Linux 6.1 and newer, or without the bpf_dynptr_size kfunc the
// fixture reads a record's size with, Linux 6.4 and newer, and when bpf()
// is not permitted.
func skipWithoutUserRingbuf(t *testing.T) {
	t.Helper()

	ok, err := LibbpfProbeBpfMapType(BPF_MAP_TYPE_USER_RINGBUF)
	skipIfNotPermitted(t, err)
	if err != nil {
		t.Fatalf("probe the USER_RINGBUF map type: %v", err)
	}
	if !ok {
		t.Skip("kernel has no user ring buffer")
	}
	kernelTypeID(t, requireKernelBTF(t), "bpf_dynptr_size", btf.KindFunc)
}

// userRingTarget is user_ringbuf.bpf.o loaded for this process with
// drain_records attached to the getppid tracepoint.
type userRingTarget struct {
	obj                       *BpfObject
	ring, data, bss, received *BpfMap
}

func loadUserRingTarget(t *testing.T) *userRingTarget {
	t.Helper()

	skipWithoutUserRingbuf(t)
	obj := openProg(t, userRingObject)
	tgid := binary.NativeEndian.AppendUint32(nil, uint32(os.Getpid()))
	mustSucceed(t, "set target_tgid", BpfMapSetInitialValue(BpfObjectFindMapByName(obj, ".rodata"), tgid))
	loadOrSkip(t, obj)

	link, err := BpfProgramAttach(BpfObjectFindProgramByName(obj, "drain_records"))
	mustSucceed(t, "attach drain_records", err)
	t.Cleanup(func() { BpfLinkDestroy(link) })

	u := &userRingTarget{
		obj:      obj,
		ring:     BpfObjectFindMapByName(obj, "user_rb"),
		data:     BpfObjectFindMapByName(obj, ".data"),
		bss:      BpfObjectFindMapByName(obj, ".bss"),
		received: BpfObjectFindMapByName(obj, "received"),
	}
	checkUserRingGlobals(t, obj, u)
	return u
}

// checkUserRingGlobals requires the fixture's globals at the offsets the
// test and the oracle use, so a layout clang changes cannot mislead both.
func checkUserRingGlobals(t *testing.T, obj *BpfObject, u *userRingTarget) {
	t.Helper()

	if BpfMapValueSize(u.data) != userRingDataSize || BpfMapValueSize(u.bss) != userRingBssSize {
		t.Fatalf(".data and .bss of %d and %d bytes, want %d and %d", BpfMapValueSize(u.data), BpfMapValueSize(u.bss), userRingDataSize, userRingBssSize)
	}
	for _, v := range []struct {
		section, name string
		offset        uint32
	}{
		{".data", "drain_flags", userRingDataFlags},
		{".data", "stop_after", userRingDataStopAfter},
		{".bss", "drains", userRingBssDrains},
		{".bss", "drain_ret", userRingBssDrainRet},
		{".bss", "received_cnt", userRingBssReceivedCnt},
	} {
		if got := datasecVarOffset(t, obj.btf, v.section, v.name); got != v.offset {
			t.Fatalf("%s %s at offset %d, the test and the oracle use %d", v.section, v.name, got, v.offset)
		}
	}
}

// newRing makes a user ring buffer for user_rb until the test ends.
func (u *userRingTarget) newRing(t *testing.T) *UserRingBuffer {
	t.Helper()

	rb, err := UserRingBufferNew(BpfMapFD(u.ring), nil)
	mustSucceed(t, "UserRingBufferNew", err)
	t.Cleanup(func() { UserRingBufferFree(rb) })
	return rb
}

// drain sets the drain flags and the callback's limit, calls getppid once,
// so the program drains the ring, and returns the drain's return value.
func (u *userRingTarget) drain(t *testing.T, flags uint64, stopAfter uint32) int64 {
	t.Helper()

	data := make([]byte, userRingDataSize)
	binary.NativeEndian.PutUint64(data[userRingDataFlags:], flags)
	binary.NativeEndian.PutUint32(data[userRingDataStopAfter:], stopAfter)
	mustSucceed(t, "set .data", BpfMapUpdateElem(u.data, make([]byte, 4), data, 0))
	unix.Getppid()
	return int64(binary.NativeEndian.Uint64(u.bssValue(t)[userRingBssDrainRet:]))
}

func (u *userRingTarget) bssValue(t *testing.T) []byte {
	t.Helper()

	bss := make([]byte, userRingBssSize)
	mustSucceed(t, "lookup .bss", BpfMapLookupElem(u.bss, make([]byte, 4), bss, 0))
	return bss
}

// records returns how many drains ran and every record the program
// received, as the oracle prints them.
func (u *userRingTarget) records(t *testing.T) (uint32, []userRingRecord) {
	t.Helper()

	bss := u.bssValue(t)
	cnt := binary.NativeEndian.Uint32(bss[userRingBssReceivedCnt:])
	recs := make([]userRingRecord, 0, cnt)
	value := make([]byte, BpfMapValueSize(u.received))
	for i := uint32(0); i < cnt; i++ {
		mustSucceed(t, "lookup received", BpfMapLookupElem(u.received, binary.NativeEndian.AppendUint32(nil, i), value, 0))
		size := binary.NativeEndian.Uint32(value)
		recs = append(recs, userRingRecord{
			Size:  size,
			Drain: binary.NativeEndian.Uint32(value[4:]),
			Head:  hex.EncodeToString(value[8 : 8+min(size, userRingRecordHead)]),
		})
	}
	return binary.NativeEndian.Uint32(bss[userRingBssDrains:]), recs
}

// userRingView is the test's own read-only mapping of a user ring buffer
// map, separate from the port's, as the oracle maps it.
type userRingView struct {
	consumer, producer, data []byte
	mask                     uint64
}

func mapUserRingView(t *testing.T, m *BpfMap) userRingView {
	t.Helper()

	page, size := os.Getpagesize(), int(BpfMapMaxEntries(m))
	consumer, err := mmap.Map(BpfMapFD(m), 0, page, unix.PROT_READ, unix.MAP_SHARED)
	mustSucceed(t, "map the consumer page", err)
	t.Cleanup(func() { _ = mmap.Unmap(consumer) })
	producer, err := mmap.Map(BpfMapFD(m), int64(page), page+2*size, unix.PROT_READ, unix.MAP_SHARED)
	mustSucceed(t, "map the data pages", err)
	t.Cleanup(func() { _ = mmap.Unmap(producer) })
	return userRingView{consumer: consumer, producer: producer, data: producer[page:], mask: uint64(size - 1)}
}

func (v userRingView) prod() uint64 { return sys.LoadAcquire64(v.producer) }
func (v userRingView) cons() uint64 { return sys.LoadAcquire64(v.consumer) }

// header returns the 8-byte record header at position pos in hex.
func (v userRingView) header(pos uint64) string {
	off := pos & v.mask
	return hex.EncodeToString(v.data[off : off+8])
}

// userRingPattern is byte i of the record with id, as the oracle writes
// it.
func userRingPattern(id int, i int) byte {
	return byte(id*0x25 + i*0x0b + 1)
}

func fillUserRingSample(id int, sample *UserRingBufferSample) {
	for i := range sample.Data {
		sample.Data[i] = userRingPattern(id, i)
	}
}

// userRingPatternHead is the hex of the first bytes the program keeps of
// a size-byte record with id.
func userRingPatternHead(id int, size uint32) string {
	head := make([]byte, min(size, userRingRecordHead))
	for i := range head {
		head[i] = userRingPattern(id, i)
	}
	return hex.EncodeToString(head)
}

// userRingReplay runs the oracle's steps through the port against the
// same program.
type userRingReplay struct {
	t         *testing.T
	target    *userRingTarget
	rb        *UserRingBuffer
	view      userRingView
	samples   map[int]*UserRingBufferSample
	headerPos map[int]uint64
}

func (r *userRingReplay) run(want userRingStep) userRingStep {
	switch want.Op {
	case "reserve":
		return r.reserve(want, func() (*UserRingBufferSample, error) { return UserRingBufferReserve(r.rb, want.Size) })
	case "reserve_blocking":
		return r.reserveBlocking(want)
	case "submit":
		return r.commit(want, UserRingBufferSubmit)
	case "discard":
		return r.commit(want, UserRingBufferDiscard)
	case "drain":
		got := userRingStep{Op: want.Op, Flags: want.Flags, StopAfter: want.StopAfter}
		got.Ret = r.target.drain(r.t, want.Flags, want.StopAfter)
		got.Prod, got.Cons = r.view.prod(), r.view.cons()
		return got
	}
	r.t.Fatalf("unknown step %q", want.Op)
	return userRingStep{}
}

// reserve runs a reservation for the step's id and fills the record with
// the oracle's pattern.
func (r *userRingReplay) reserve(want userRingStep, call func() (*UserRingBufferSample, error)) userRingStep {
	got := userRingStep{Op: want.Op, ID: want.ID, Size: want.Size, TimeoutMS: want.TimeoutMS}
	r.headerPos[want.ID] = r.view.prod()
	sample, err := call()
	got.Errno = stepErrno(r.t, err)
	if sample != nil {
		r.samples[want.ID] = sample
		fillUserRingSample(want.ID, sample)
	}
	got.Prod, got.Cons = r.view.prod(), r.view.cons()
	if sample != nil {
		got.Header = r.view.header(r.headerPos[want.ID])
	}
	return got
}

func (r *userRingReplay) reserveBlocking(want userRingStep) userRingStep {
	start := time.Now()
	got := r.reserve(want, func() (*UserRingBufferSample, error) {
		return UserRingBufferReserveBlocking(r.rb, want.Size, want.TimeoutMS)
	})
	if want.TimeoutMS > 0 {
		waited := time.Since(start) >= time.Duration(want.TimeoutMS)*time.Millisecond
		got.Waited = &waited
	}
	return got
}

func (r *userRingReplay) commit(want userRingStep, commit func(*UserRingBuffer, *UserRingBufferSample) error) userRingStep {
	mustSucceed(r.t, want.Op, commit(r.rb, r.samples[want.ID]))
	return userRingStep{
		Op:     want.Op,
		ID:     want.ID,
		Prod:   r.view.prod(),
		Cons:   r.view.cons(),
		Header: r.view.header(r.headerPos[want.ID]),
	}
}

// stepErrno returns the errno of a port error, 0 for nil.
func stepErrno(t *testing.T, err error) int32 {
	t.Helper()

	if err == nil {
		return 0
	}
	var lerr *Error
	if !errors.As(err, &lerr) {
		t.Fatalf("error %v is not an *Error", err)
	}
	return int32(lerr.Errno)
}

func describeStep(s userRingStep) string {
	waited := "-"
	if s.Waited != nil {
		waited = fmt.Sprint(*s.Waited)
	}
	return fmt.Sprintf("%s id=%d size=%d timeout=%d waited=%s flags=%d stop_after=%d errno=%d ret=%d prod=%d cons=%d header=%s",
		s.Op, s.ID, s.Size, s.TimeoutMS, waited, s.Flags, s.StopAfter, s.Errno, s.Ret, s.Prod, s.Cons, s.Header)
}

// userRingNewCases runs UserRingBufferNew on a closed descriptor, the
// kernel ring buffer and the array, as the oracle does.
func userRingNewCases(t *testing.T, u *userRingTarget) []userRingNewCase {
	t.Helper()

	closed, err := unix.FcntlInt(uintptr(BpfMapFD(u.ring)), unix.F_DUPFD_CLOEXEC, userRingClosedFD)
	mustSucceed(t, "duplicate a descriptor", err)
	unix.Close(closed)

	fds := []struct {
		name string
		fd   int
	}{
		{"closed", closed},
		{"ringbuf", BpfMapFD(BpfObjectFindMapByName(u.obj, "kernel_rb"))},
		{"array", BpfMapFD(u.received)},
	}
	var got []userRingNewCase
	for _, c := range fds {
		rb, err := UserRingBufferNew(c.fd, nil)
		UserRingBufferFree(rb)
		got = append(got, userRingNewCase{Case: c.name, Errno: stepErrno(t, err), Warning: errorLog(err)})
	}
	return got
}

func errorLog(err error) string {
	var lerr *Error
	if errors.As(err, &lerr) {
		return lerr.Log
	}
	return ""
}

// descriptorNumber matches the descriptor numbers in libbpf's messages,
// which differ between the oracle's run and the test's.
var descriptorNumber = regexp.MustCompile(`fd=-?[0-9]+`)

func compareUserRingNewCases(t *testing.T, got, want []userRingNewCase) {
	t.Helper()

	if len(got) != len(want) {
		t.Fatalf("%d new cases, want %d", len(got), len(want))
	}
	for i := range want {
		g, w := got[i], want[i]
		g.Warning = descriptorNumber.ReplaceAllString(g.Warning, "fd=N")
		w.Warning = descriptorNumber.ReplaceAllString(w.Warning, "fd=N")
		if g != w {
			t.Errorf("new %s = %+v, want %+v", w.Case, g, w)
		}
	}
}

// TestUserRingBufferOracle drives the port's producer through the
// oracle's script against the same program and compares every step and
// what the program received with libbpf's: the refusals of
// UserRingBufferNew with libbpf's messages, the reservation refusals,
// records submitted and discarded, a drain the callback stops, a busy
// record that holds back the one behind it, a full ring, records that wrap
// around the end of the ring and the blocking reservation without a time
// limit and with one. The producer and consumer positions and the record
// headers come from the test's own mapping of the ring after each step.
func TestUserRingBufferOracle(t *testing.T) {
	var f userRingFixture
	readOracleJSON(t, "user-ringbuf.json", &f)
	u := loadUserRingTarget(t)
	if got := BpfMapMaxEntries(u.ring); got != f.RingSize {
		t.Fatalf("ring of %d bytes, the fixture's of %d", got, f.RingSize)
	}

	compareUserRingNewCases(t, userRingNewCases(t, u), f.New)

	r := &userRingReplay{
		t:         t,
		target:    u,
		rb:        u.newRing(t),
		view:      mapUserRingView(t, u.ring),
		samples:   map[int]*UserRingBufferSample{},
		headerPos: map[int]uint64{},
	}
	for i, want := range f.Steps {
		if got := r.run(want); !reflect.DeepEqual(got, want) {
			t.Fatalf("step %d:\n got %s\nwant %s", i, describeStep(got), describeStep(want))
		}
	}

	drains, recs := u.records(t)
	if drains != f.Drains {
		t.Errorf("%d drains, want %d", drains, f.Drains)
	}
	if !reflect.DeepEqual(recs, f.Received) {
		t.Errorf("received %+v\nwant %+v", recs, f.Received)
	}
}

// TestUserRingBufferMapping checks the port's mapping of a real map: the
// consumer page, the producer page with twice the data pages after it,
// which alias, and a record's header and data written where the kernel and
// a second mapping see them.
func TestUserRingBufferMapping(t *testing.T) {
	u := loadUserRingTarget(t)
	rb := u.newRing(t)
	view := mapUserRingView(t, u.ring)
	page, size := os.Getpagesize(), int(BpfMapMaxEntries(u.ring))

	if len(rb.consumer) != page || len(rb.producer) != page+2*size || len(rb.data) != 2*size || rb.mask != uint64(size-1) {
		t.Fatalf("consumer %d, producer %d, data %d bytes and mask %#x for a %d-byte ring", len(rb.consumer), len(rb.producer), len(rb.data), rb.mask, size)
	}

	sample := reserveOK(t, rb, 40)
	fillUserRingSample(1, sample)
	if got := view.header(0); got != "2800008000000000" {
		t.Errorf("header in the second mapping = %s, want the busy 40-byte header", got)
	}
	if got, want := view.data[8:48], sample.Data; string(got) != string(want) {
		t.Errorf("data in the second mapping = %x, want %x", got, want)
	}
	if string(rb.data[size+8:size+48]) != string(sample.Data) {
		t.Error("the second copy of the data pages does not alias the first")
	}

	mustSucceed(t, "submit", UserRingBufferSubmit(rb, sample))
	if ret := u.drain(t, 0, 0); ret != 1 {
		t.Fatalf("drain returned %d, want 1", ret)
	}
	if got := sys.LoadAcquire64(rb.consumer); got != 48 {
		t.Errorf("consumer position %d after the drain, want 48", got)
	}
}

// fillUserRing submits one record that fills the whole ring.
func fillUserRing(t *testing.T, u *userRingTarget, rb *UserRingBuffer) {
	t.Helper()

	sample := reserveOK(t, rb, BpfMapMaxEntries(u.ring)-ringbufHeaderSize)
	mustSucceed(t, "submit the full record", UserRingBufferSubmit(rb, sample))
}

type blockingResult struct {
	sample   *UserRingBufferSample
	err      error
	started  time.Time
	finished time.Time
}

// reserveBlockingAsync starts a blocking reservation of size bytes on its
// own thread and returns once that thread sleeps in epoll_wait, so a drain
// after it can only reach the producer through the kernel's wakeup or the
// timeout.
func reserveBlockingAsync(t *testing.T, rb *UserRingBuffer, size uint32, timeoutMS int) <-chan blockingResult {
	t.Helper()

	tids := make(chan int, 1)
	done := make(chan blockingResult, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		tids <- unix.Gettid()
		started := time.Now()
		sample, err := UserRingBufferReserveBlocking(rb, size, timeoutMS)
		done <- blockingResult{sample: sample, err: err, started: started, finished: time.Now()}
	}()
	waitInEpoll(t, <-tids, done)
	return done
}

// waitInEpoll waits until thread tid sleeps in the kernel's epoll wait, by
// its wchan, do_epoll_wait or ep_poll depending on the kernel, and fails
// the test when the reservation returns first or the thread never sleeps.
func waitInEpoll(t *testing.T, tid int, done <-chan blockingResult) {
	t.Helper()

	wchan := fmt.Sprintf("/proc/self/task/%d/wchan", tid)
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if len(done) > 0 {
			t.Fatal("the reservation returned before it slept in epoll_wait")
		}
		raw, err := os.ReadFile(wchan)
		if name := strings.TrimSpace(string(raw)); err == nil && (name == "do_epoll_wait" || name == "ep_poll") {
			return
		}
	}
	t.Fatalf("thread %d never slept in epoll_wait", tid)
}

// TestUserRingBufferReserveBlockingTimeout checks that a blocking
// reservation on a full ring, which the kernel does not report as
// writable, sleeps for the whole timeout and returns ENOSPC.
func TestUserRingBufferReserveBlockingTimeout(t *testing.T) {
	u := loadUserRingTarget(t)
	rb := u.newRing(t)
	fillUserRing(t, u, rb)

	start := time.Now()
	_, err := UserRingBufferReserveBlocking(rb, 8, 100)
	checkUserRingError(t, "full ring", err, "user_ring_buffer__reserve_blocking", unix.ENOSPC)
	if elapsed := time.Since(start); elapsed < 100*time.Millisecond {
		t.Errorf("returned after %v, before the timeout", elapsed)
	}
}

// TestUserRingBufferReserveBlockingWakeup checks that the kernel wakes a
// producer waiting on a full ring when the program drains it: the
// reservation returns long before its timeout, and the record it fills
// reaches the program.
func TestUserRingBufferReserveBlockingWakeup(t *testing.T) {
	u := loadUserRingTarget(t)
	rb := u.newRing(t)
	fillUserRing(t, u, rb)

	done := reserveBlockingAsync(t, rb, 8, 10000)
	if ret := u.drain(t, 0, 0); ret != 1 {
		t.Fatalf("drain returned %d, want 1", ret)
	}
	res := <-done
	mustSucceed(t, "woken reservation", res.err)
	if waited := res.finished.Sub(res.started); waited >= 10*time.Second {
		t.Fatalf("the reservation took %v, as long as its timeout", waited)
	}

	fillUserRingSample(7, res.sample)
	mustSucceed(t, "submit", UserRingBufferSubmit(rb, res.sample))
	if ret := u.drain(t, 0, 0); ret != 1 {
		t.Fatalf("second drain returned %d, want 1", ret)
	}
	_, recs := u.records(t)
	want := userRingRecord{Size: 8, Drain: 2, Head: userRingPatternHead(7, 8)}
	if got := recs[len(recs)-1]; got != want {
		t.Errorf("last record %+v, want %+v", got, want)
	}
}

// TestUserRingBufferReserveBlockingNoWakeup checks a drain with
// BPF_RB_NO_WAKEUP: it frees the ring without waking the producer, which
// sleeps for its whole timeout and then gets the record from its last
// attempt.
func TestUserRingBufferReserveBlockingNoWakeup(t *testing.T) {
	u := loadUserRingTarget(t)
	rb := u.newRing(t)
	fillUserRing(t, u, rb)

	const timeout = 600 * time.Millisecond
	done := reserveBlockingAsync(t, rb, 8, int(timeout/time.Millisecond))
	if ret := u.drain(t, bpfRbNoWakeup, 0); ret != 1 {
		t.Fatalf("drain returned %d, want 1", ret)
	}
	res := <-done
	mustSucceed(t, "reservation after the timeout", res.err)
	if waited := res.finished.Sub(res.started); waited < timeout {
		t.Errorf("the reservation returned after %v, before its timeout", waited)
	}
}
