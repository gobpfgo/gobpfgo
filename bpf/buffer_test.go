// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package bpf_test

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/gobpfgo/gobpfgo/bpf"
	"github.com/gobpfgo/gobpfgo/libbpf"
	"golang.org/x/sys/unix"
)

const (
	ringbufObject     = progsDir + "/ringbuf.bpf.o"
	perfbufObject     = progsDir + "/perfbuf.bpf.o"
	userRingbufObject = progsDir + "/user_ringbuf.bpf.o"

	// taskCommLen is the kernel's TASK_COMM_LEN, the size of ringbuf.bpf.c's
	// target_comm.
	taskCommLen = 16
)

// ringbufFixture is the oracle's ringbuf.json, as the core TestRingBuffer
// reads it: the record value each ring gets for one open.
type ringbufFixture struct {
	ObjectName string   `json:"object_name"`
	Program    string   `json:"program"`
	Map        string   `json:"map"`
	Map2       string   `json:"map2"`
	Samples    []uint32 `json:"samples"`
	Samples2   []uint32 `json:"samples2"`
}

// perfbufFixture is the oracle's perfbuf.json, as the core TestPerfBuffer
// reads it.
type perfbufFixture struct {
	ObjectName string   `json:"object_name"`
	Program    string   `json:"program"`
	Map        string   `json:"map"`
	Samples    []uint32 `json:"samples"`
	Lost       uint64   `json:"lost"`
}

// readOracleJSON decodes the oracle fixture name into v.
func readOracleJSON(t *testing.T, name string, v any) {
	t.Helper()

	data, err := os.ReadFile(filepath.Join(oracleDir, name))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatalf("parse fixture %s: %v", name, err)
	}
}

// checkCoreError fails the test unless err is the core *libbpf.Error of op
// with errno, so a forwarder is known to have reached the core call.
func checkCoreError(t *testing.T, what string, err error, op string, errno syscall.Errno) {
	t.Helper()

	var coreErr *libbpf.Error
	if !errors.As(err, &coreErr) || coreErr.Op != op || coreErr.Errno != errno {
		t.Errorf("%s = %v, want the core %s %v error", what, err, op, errno)
	}
}

// processComm returns this process's command name as bpf_get_current_comm
// returns it: the 16-byte kernel comm, NUL-padded. A name, unlike a PID, is
// the same in every PID namespace.
func processComm(t *testing.T) []byte {
	t.Helper()

	data, err := os.ReadFile("/proc/self/comm")
	if err != nil {
		t.Fatalf("read /proc/self/comm: %v", err)
	}
	name := strings.TrimSuffix(string(data), "\n")
	if name == "" {
		t.Fatal("/proc/self/comm is empty")
	}
	comm := make([]byte, taskCommLen)
	copy(comm[:taskCommLen-1], name)
	return comm
}

// TestRingBuffer runs the core TestRingBuffer through the layer on
// ringbuf.bpf.o, whose kprobe on do_sys_openat2 writes one record to each
// of its two rings for an open of a process with the command name in
// target_comm. One reader reads both rings, the second added with Add. A
// command name no process has produces no record; the test's own produces
// the fixture's records through Poll, Consume and ConsumeN, and a callback
// that returns a negative errno stops Consume with it. Closing a second
// reader leaves the map to its Object, and closing the Object leaves the
// reader working, while its Maps are ErrClosed for the constructor and Add.
// It needs root and skips when the kernel refuses bpf(), the kprobe or the
// ring buffer with EPERM or EACCES.
func TestRingBuffer(t *testing.T) {
	var f ringbufFixture
	readOracleJSON(t, "ringbuf.json", &f)
	if len(f.Samples) == 0 || len(f.Samples2) == 0 {
		t.Fatal("ringbuf fixture has no samples")
	}

	obj := loadObject(t, ringbufObject)
	if got := obj.Name(); got != f.ObjectName {
		t.Fatalf("object name = %q, want %q", got, f.ObjectName)
	}
	prog := obj.Program(f.Program)
	events, events2, data := obj.Map(f.Map), obj.Map(f.Map2), obj.Map(".data")
	if prog == nil || events == nil || events2 == nil || data == nil {
		t.Fatal("program, ring buffer or .data maps not found")
	}
	// Only the opens of processes with this test's command name produce
	// records, so other processes, such as the libbpf package's test binary
	// running at the same time, cannot add any. Start with a name no
	// process has, so the first poll proves the filter drops the test's
	// own opens.
	wrongComm := make([]byte, taskCommLen)
	copy(wrongComm, "gobpfgo-none")
	if err := data.Update(u32Key(0), wrongComm, libbpf.BPF_ANY); err != nil {
		t.Fatalf("set the wrong target_comm: %v", err)
	}

	link, err := prog.AttachKprobe(false, "do_sys_openat2")
	if err != nil {
		skipIfNotPermitted(t, "kprobe attach", err)
		t.Fatalf("AttachKprobe: %v", err)
	}
	defer link.Destroy()

	var first, second []uint32
	var failErrno syscall.Errno
	sample := func(dst *[]uint32) func([]byte) int {
		return func(data []byte) int {
			if failErrno != 0 {
				return -int(failErrno)
			}
			if len(data) != 4 {
				return -int(unix.EINVAL)
			}
			*dst = append(*dst, binary.NativeEndian.Uint32(data))
			return 0
		}
	}
	checkSamples := func(when string, n1, n2 int) {
		t.Helper()
		want1 := slices.Repeat(f.Samples, n1)
		want2 := slices.Repeat(f.Samples2, n2)
		if !slices.Equal(first, want1) || !slices.Equal(second, want2) {
			t.Fatalf("%s: samples %#x and %#x, want %#x and %#x", when, first, second, want1, want2)
		}
	}

	rb, err := bpf.NewRingBuffer(events, sample(&first))
	if err != nil {
		skipIfNotPermitted(t, "ring buffer", err)
		t.Fatalf("NewRingBuffer: %v", err)
	}
	defer rb.Close()
	if err := rb.Add(events2, sample(&second)); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if fd := rb.EpollFD(); fd < 0 {
		t.Fatalf("epoll fd = %d", fd)
	}

	// A nil callback goes to the core as nil, and a map of another type
	// is refused by the core.
	if other, err := bpf.NewRingBuffer(events, nil); other != nil {
		t.Fatal("NewRingBuffer with a nil callback returned a reader")
	} else {
		checkCoreError(t, "NewRingBuffer with a nil callback", err, "ring_buffer__new", unix.EINVAL)
	}
	checkCoreError(t, "Add with a nil callback", rb.Add(events2, nil), "ring_buffer__add", unix.EINVAL)
	if other, err := bpf.NewRingBuffer(data, sample(&first)); other != nil {
		t.Fatal("NewRingBuffer over an array returned a reader")
	} else {
		checkCoreError(t, "NewRingBuffer over an array", err, "ring_buffer__new", unix.EINVAL)
	}

	triggerOpen(t)
	if count, err := rb.Poll(100); err != nil {
		t.Fatalf("Poll with the wrong comm: %v", err)
	} else if count != 0 {
		t.Fatalf("Poll with the wrong comm consumed %d records, want none", count)
	}
	checkSamples("wrong comm", 0, 0)

	if err := data.Update(u32Key(0), processComm(t), libbpf.BPF_ANY); err != nil {
		t.Fatalf("set target_comm: %v", err)
	}

	triggerOpen(t)
	if count, err := rb.Poll(1000); err != nil || count != 2 {
		t.Fatalf("Poll = %d, %v; want 2 records", count, err)
	}
	checkSamples("Poll", 1, 1)

	triggerOpen(t)
	if count, err := rb.Consume(); err != nil || count != 2 {
		t.Fatalf("Consume = %d, %v; want 2 records", count, err)
	}
	checkSamples("Consume", 2, 2)

	// ConsumeN takes the first ring's record and leaves the second's.
	triggerOpen(t)
	if count, err := rb.ConsumeN(1); err != nil || count != 1 {
		t.Fatalf("ConsumeN(1) = %d, %v; want 1 record", count, err)
	}
	checkSamples("ConsumeN", 3, 2)

	// The callback's negative errno stops Consume and becomes its error;
	// the record is consumed either way.
	failErrno = unix.ECANCELED
	count, err := rb.Consume()
	checkCoreError(t, "Consume with a failing callback", err, "ring_buffer__consume", unix.ECANCELED)
	if count != 0 {
		t.Errorf("Consume with a failing callback counted %d records, want 0", count)
	}
	failErrno = 0
	if count, err := rb.Consume(); err != nil || count != 0 {
		t.Fatalf("Consume after the failure = %d, %v; want no record left", count, err)
	}
	checkSamples("failing callback", 3, 2)

	// Close leaves the map to its Object: another reader of events closed
	// twice is the core EINVAL, and the map's descriptor still maps.
	other, err := bpf.NewRingBuffer(events, sample(&first))
	if err != nil {
		t.Fatalf("NewRingBuffer for a second reader: %v", err)
	}
	other.Close()
	other.Close()
	if fd := other.EpollFD(); fd != -1 {
		t.Errorf("epoll fd after Close = %d, want -1", fd)
	}
	_, err = other.Consume()
	checkCoreError(t, "Consume after Close", err, "ring_buffer__consume", unix.EINVAL)
	if events.FD() < 0 {
		t.Fatalf("events FD after a reader's Close = %d", events.FD())
	}
	again, err := bpf.NewRingBuffer(events, sample(&first))
	if err != nil {
		t.Fatalf("NewRingBuffer after another reader's Close: %v", err)
	}
	again.Close()

	// Closing the Object leaves the reader, whose mappings keep both rings
	// alive while the attached program writes to them.
	if err := obj.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	triggerOpen(t)
	if count, err := rb.Poll(1000); err != nil || count != 2 {
		t.Fatalf("Poll after the Object's Close = %d, %v; want 2 records", count, err)
	}
	checkSamples("after the Object's Close", 4, 3)
	if r, err := bpf.NewRingBuffer(events, sample(&first)); r != nil || !errors.Is(err, bpf.ErrClosed) {
		t.Errorf("NewRingBuffer of a closed Object's map = %v, %v; want ErrClosed", r, err)
	}
	if err := rb.Add(events2, sample(&second)); !errors.Is(err, bpf.ErrClosed) {
		t.Errorf("Add of a closed Object's map = %v, want ErrClosed", err)
	}

	rb.Close()
	rb.Close()
	if fd := rb.EpollFD(); fd != -1 {
		t.Errorf("epoll fd after Close = %d, want -1", fd)
	}
	_, err = rb.Poll(0)
	checkCoreError(t, "Poll after Close", err, "ring_buffer__poll", unix.EINVAL)
}

// TestPerfBuffer runs the core TestPerfBuffer through the layer on
// perfbuf.bpf.o, whose kprobe on do_sys_openat2 writes the fixture's
// value to the perf event array for every open of any process: the
// accessors, a record through Poll, Consume and ConsumeBuffer, and no lost
// records. The callback counts are lower bounds because other processes
// open files too.
//
// The lost callback is not driven: the core test never makes the kernel
// drop a record, it only checks that none is lost, so there is no
// deterministic trigger to mirror. A PERF_RECORD_LOST needs one CPU's ring
// to overflow and then a later write on that CPU, which depends on the
// scheduler and on every other process's opens. The lost callback is only
// passed through, wrapped as the sample one is.
//
// After Close, a second reader without callbacks and with options maps
// the same map again, which shows Close left the map to its Object, and
// reads records without calling the first reader's callbacks. It needs
// root and skips when the kernel refuses bpf(), the kprobe or the perf
// events with EPERM or EACCES.
func TestPerfBuffer(t *testing.T) {
	var f perfbufFixture
	readOracleJSON(t, "perfbuf.json", &f)
	if len(f.Samples) == 0 {
		t.Fatal("perfbuf fixture has no samples")
	}

	obj := loadObject(t, perfbufObject)
	if got := obj.Name(); got != f.ObjectName {
		t.Fatalf("object name = %q, want %q", got, f.ObjectName)
	}
	prog, events := obj.Program(f.Program), obj.Map(f.Map)
	if prog == nil || events == nil {
		t.Fatal("program or perf event map not found")
	}

	link, err := prog.AttachKprobe(false, "do_sys_openat2")
	if err != nil {
		skipIfNotPermitted(t, "kprobe attach", err)
		t.Fatalf("AttachKprobe: %v", err)
	}
	defer link.Destroy()

	var samples []uint32
	var lost uint64
	sample := func(_ int, data []byte) {
		if len(data) == 4 {
			samples = append(samples, binary.NativeEndian.Uint32(data))
		}
	}
	lostFn := func(_ int, count uint64) { lost += count }

	if pb, err := bpf.NewPerfBuffer(events, 3, sample, lostFn, nil); pb != nil {
		t.Fatal("NewPerfBuffer with 3 pages returned a reader")
	} else {
		checkCoreError(t, "NewPerfBuffer with 3 pages", err, "perf_buffer__new", unix.EINVAL)
	}

	const pageCnt = 8
	pb, err := bpf.NewPerfBuffer(events, pageCnt, sample, lostFn, nil)
	if err != nil {
		skipIfNotPermitted(t, "perf buffer", err)
		t.Fatalf("NewPerfBuffer: %v", err)
	}
	defer pb.Close()

	cnt := pb.BufferCnt()
	if cnt < 1 {
		t.Fatalf("buffer count = %d, want at least 1", cnt)
	}
	if fd := pb.EpollFD(); fd < 0 {
		t.Fatalf("epoll fd = %d", fd)
	}
	if fd, err := pb.BufferFD(0); err != nil || fd < 0 {
		t.Fatalf("BufferFD(0) = %d, %v", fd, err)
	}
	page := unix.Getpagesize()
	base, size, err := pb.Buffer(0)
	if err != nil {
		t.Fatalf("Buffer(0): %v", err)
	}
	if size != pageCnt*page || len(base) != size+page {
		t.Fatalf("Buffer(0) = %d bytes of a %d-byte ring, want %d of %d", len(base), size, pageCnt*page+page, pageCnt*page)
	}
	if fd, err := pb.BufferFD(cnt); fd != -1 {
		t.Errorf("BufferFD past the last buffer = %d, want -1", fd)
	} else {
		checkCoreError(t, "BufferFD past the last buffer", err, "perf_buffer__buffer_fd", unix.EINVAL)
	}
	if buf, size, err := pb.Buffer(cnt); buf != nil || size != 0 {
		t.Errorf("Buffer past the last buffer = %d bytes of %d", len(buf), size)
	} else {
		checkCoreError(t, "Buffer past the last buffer", err, "perf_buffer__buffer", unix.EINVAL)
	}
	checkCoreError(t, "ConsumeBuffer past the last buffer", pb.ConsumeBuffer(cnt), "perf_buffer__consume_buffer", unix.EINVAL)

	triggerOpen(t)
	count, err := pb.Poll(1000)
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if count < 1 || len(samples) == 0 {
		t.Fatalf("Poll returned %d, collected %d samples", count, len(samples))
	}
	if lost != f.Lost {
		t.Fatalf("lost = %d, want %d", lost, f.Lost)
	}

	triggerOpen(t)
	if err := pb.Consume(); err != nil {
		t.Fatalf("Consume: %v", err)
	}
	if len(samples) < 2 {
		t.Fatalf("Consume collected %d samples, want at least 2", len(samples))
	}

	triggerOpen(t)
	if err := pb.ConsumeBuffer(0); err != nil {
		t.Fatalf("ConsumeBuffer(0): %v", err)
	}
	if err := pb.Consume(); err != nil {
		t.Fatalf("Consume after ConsumeBuffer: %v", err)
	}
	if len(samples) < 3 {
		t.Fatalf("ConsumeBuffer collected %d samples, want at least 3", len(samples))
	}
	for i, s := range samples {
		if s != f.Samples[0] {
			t.Fatalf("sample %d = %#x, want %#x", i, s, f.Samples[0])
		}
	}

	pb.Close()
	pb.Close()
	if fd := pb.EpollFD(); fd != -1 || pb.BufferCnt() != 0 {
		t.Errorf("after Close: epoll fd %d, %d buffers; want -1 and 0", fd, pb.BufferCnt())
	}
	checkCoreError(t, "Consume after Close", pb.Consume(), "perf_buffer__consume", unix.EINVAL)

	// Close left the map to its Object, which a new reader maps again. Its
	// nil callbacks go to the core as nil, which skips the records.
	quiet, err := bpf.NewPerfBuffer(events, 1, nil, nil, &libbpf.PerfBufferOpts{SamplePeriod: 1})
	if err != nil {
		t.Fatalf("NewPerfBuffer after Close: %v", err)
	}
	defer quiet.Close()
	nSamples, nLost := len(samples), lost
	triggerOpen(t)
	if count, err := quiet.Poll(1000); err != nil || count < 1 {
		t.Fatalf("Poll without callbacks = %d, %v; want at least 1 buffer", count, err)
	}
	if len(samples) != nSamples || lost != nLost {
		t.Errorf("a closed reader's callbacks ran: %d samples, %d lost; want %d and %d", len(samples), lost, nSamples, nLost)
	}
}

// The layout of user_ringbuf.bpf.c's globals, as the core user ring buffer
// tests have it: drain_flags and stop_after in .data, drains, drain_ret and
// received_cnt in .bss. The core tests check the offsets against the
// object's BTF; this test checks the section sizes.
const (
	userRingDataSize       = 12
	userRingDataFlags      = 0
	userRingDataStopAfter  = 8
	userRingBssSize        = 20
	userRingBssDrains      = 0
	userRingBssDrainRet    = 8
	userRingBssReceivedCnt = 16

	// userRingRecordHead is how many bytes of a record the program keeps.
	userRingRecordHead = 64
)

// userRingRecord is one record the program received: its size, the drain
// that delivered it and its first bytes.
type userRingRecord struct {
	size, drain uint32
	head        string
}

// userRingTarget is user_ringbuf.bpf.o loaded through the layer for this
// process, with drain_records attached to the getppid tracepoint.
type userRingTarget struct {
	obj                       *bpf.Object
	ring, data, bss, received *bpf.Map
}

// loadUserRingTarget loads user_ringbuf.bpf.o as the core tests do. It
// skips the test on a kernel without user ring buffers, Linux 6.1, or
// without the bpf_dynptr_size kfunc the program reads a record's size
// with, Linux 6.4, and when the kernel refuses bpf() or the attach with
// EPERM or EACCES.
func loadUserRingTarget(t *testing.T) *userRingTarget {
	t.Helper()

	ok, err := libbpf.LibbpfProbeBpfMapType(libbpf.BPF_MAP_TYPE_USER_RINGBUF)
	skipIfNotPermitted(t, "map type probe", err)
	if err != nil {
		t.Fatalf("probe the USER_RINGBUF map type: %v", err)
	}
	if !ok {
		t.Skip("kernel has no user ring buffer")
	}
	if !kernelFuncHas(t, "bpf_dynptr_size") {
		t.Skip("kernel BTF has no FUNC bpf_dynptr_size")
	}

	obj := openObject(t, userRingbufObject)
	if err := obj.Map(".rodata").SetInitialValue(u32Key(uint32(os.Getpid()))); err != nil {
		t.Fatalf("set target_tgid: %v", err)
	}
	if err := obj.Load(); err != nil {
		skipIfNotPermitted(t, "bpf()", err)
		t.Fatalf("Load: %v", err)
	}
	link, err := obj.Program("drain_records").Attach()
	if err != nil {
		skipIfNotPermitted(t, "tracepoint attach", err)
		t.Fatalf("attach drain_records: %v", err)
	}
	t.Cleanup(link.Destroy)

	u := &userRingTarget{
		obj:      obj,
		ring:     obj.Map("user_rb"),
		data:     obj.Map(".data"),
		bss:      obj.Map(".bss"),
		received: obj.Map("received"),
	}
	if u.data.ValueSize() != userRingDataSize || u.bss.ValueSize() != userRingBssSize {
		t.Fatalf(".data and .bss of %d and %d bytes, want %d and %d", u.data.ValueSize(), u.bss.ValueSize(), userRingDataSize, userRingBssSize)
	}
	return u
}

// drain sets the drain flags and the callback's limit, calls getppid once,
// so the program drains the ring, and returns the drain's return value.
func (u *userRingTarget) drain(t *testing.T, flags uint64, stopAfter uint32) int64 {
	t.Helper()

	data := make([]byte, userRingDataSize)
	binary.NativeEndian.PutUint64(data[userRingDataFlags:], flags)
	binary.NativeEndian.PutUint32(data[userRingDataStopAfter:], stopAfter)
	if err := u.data.Update(u32Key(0), data, libbpf.BPF_ANY); err != nil {
		t.Fatalf("set .data: %v", err)
	}
	unix.Getppid()
	return int64(binary.NativeEndian.Uint64(u.bssValue(t)[userRingBssDrainRet:]))
}

func (u *userRingTarget) bssValue(t *testing.T) []byte {
	t.Helper()

	bss := make([]byte, userRingBssSize)
	if err := u.bss.Lookup(u32Key(0), bss, 0); err != nil {
		t.Fatalf("lookup .bss: %v", err)
	}
	return bss
}

// records returns every record the program received, in order.
func (u *userRingTarget) records(t *testing.T) []userRingRecord {
	t.Helper()

	cnt := binary.NativeEndian.Uint32(u.bssValue(t)[userRingBssReceivedCnt:])
	recs := make([]userRingRecord, 0, cnt)
	value := make([]byte, u.received.ValueSize())
	for i := uint32(0); i < cnt; i++ {
		if err := u.received.Lookup(u32Key(i), value, 0); err != nil {
			t.Fatalf("lookup received %d: %v", i, err)
		}
		size := binary.NativeEndian.Uint32(value)
		recs = append(recs, userRingRecord{
			size:  size,
			drain: binary.NativeEndian.Uint32(value[4:]),
			head:  string(value[8 : 8+min(size, userRingRecordHead)]),
		})
	}
	return recs
}

// userRingPattern is byte i of the record with id, as the core tests and
// the oracle write it.
func userRingPattern(id, i int) byte {
	return byte(id*0x25 + i*0x0b + 1)
}

// userRingPatternHead is the first bytes the program keeps of a size-byte
// record with id.
func userRingPatternHead(id int, size uint32) string {
	head := make([]byte, min(size, userRingRecordHead))
	for i := range head {
		head[i] = userRingPattern(id, i)
	}
	return string(head)
}

// reserveFilled reserves a size-byte record with reserve and fills it with
// the pattern of id.
func reserveFilled(t *testing.T, what string, id int, reserve func() (*libbpf.UserRingBufferSample, error)) *libbpf.UserRingBufferSample {
	t.Helper()

	sample, err := reserve()
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	for i := range sample.Data {
		sample.Data[i] = userRingPattern(id, i)
	}
	return sample
}

// TestUserRingBuffer produces records through the layer's UserRingBuffer
// into user_ringbuf.bpf.o's user_rb, which drain_records drains on each
// getppid of this process, as the core tests drive the core producer. A
// record submitted after Reserve and one after ReserveBlocking reach the
// program; a discarded one between them does not, and a committed sample
// cannot be committed again. A record larger than the ring is E2BIG, and
// a map of another type the core EINVAL. A second producer closed twice
// leaves the map to its Object, and closing the Object leaves the producer
// working, while its Map is ErrClosed for the constructor. A closed
// producer is the core EINVAL, also for a sample it reserved before Close.
// It needs root, Linux 6.4 and the bpf_dynptr_size kfunc.
func TestUserRingBuffer(t *testing.T) {
	u := loadUserRingTarget(t)

	if r, err := bpf.NewUserRingBuffer(u.obj.Map("kernel_rb")); r != nil {
		t.Fatal("NewUserRingBuffer over a ring buffer returned a producer")
	} else {
		checkCoreError(t, "NewUserRingBuffer over a ring buffer", err, "user_ring_buffer__new", unix.EINVAL)
	}

	rb, err := bpf.NewUserRingBuffer(u.ring)
	if err != nil {
		skipIfNotPermitted(t, "user ring buffer", err)
		t.Fatalf("NewUserRingBuffer: %v", err)
	}
	defer rb.Close()

	_, err = rb.Reserve(u.ring.MaxEntries())
	checkCoreError(t, "Reserve of the whole ring", err, "user_ring_buffer__reserve", unix.E2BIG)

	submitted := reserveFilled(t, "Reserve", 1, func() (*libbpf.UserRingBufferSample, error) { return rb.Reserve(40) })
	discarded := reserveFilled(t, "Reserve", 2, func() (*libbpf.UserRingBufferSample, error) { return rb.Reserve(16) })
	blocking := reserveFilled(t, "ReserveBlocking", 3, func() (*libbpf.UserRingBufferSample, error) { return rb.ReserveBlocking(8, 0) })
	if err := rb.Submit(submitted); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	if err := rb.Discard(discarded); err != nil {
		t.Fatalf("Discard: %v", err)
	}
	if err := rb.Submit(blocking); err != nil {
		t.Fatalf("Submit of the blocking reservation: %v", err)
	}
	if submitted.Data != nil || discarded.Data != nil {
		t.Error("a committed sample kept its Data")
	}
	checkCoreError(t, "a second Submit", rb.Submit(submitted), "user_ring_buffer__submit", unix.EINVAL)
	checkCoreError(t, "Discard of a submitted sample", rb.Discard(submitted), "user_ring_buffer__discard", unix.EINVAL)
	checkCoreError(t, "a second Discard", rb.Discard(discarded), "user_ring_buffer__discard", unix.EINVAL)
	checkCoreError(t, "Submit of a nil sample", rb.Submit(nil), "user_ring_buffer__submit", unix.EINVAL)

	if ret := u.drain(t, 0, 0); ret != 2 {
		t.Fatalf("drain returned %d, want 2", ret)
	}
	want := []userRingRecord{
		{size: 40, drain: 1, head: userRingPatternHead(1, 40)},
		{size: 8, drain: 1, head: userRingPatternHead(3, 8)},
	}
	if got := u.records(t); !slices.Equal(got, want) {
		t.Fatalf("received %+v, want %+v", got, want)
	}

	// Close leaves the map to its Object: another producer of user_rb
	// closed twice is the core EINVAL, and the first one still delivers.
	other, err := bpf.NewUserRingBuffer(u.ring)
	if err != nil {
		t.Fatalf("NewUserRingBuffer for a second producer: %v", err)
	}
	other.Close()
	other.Close()
	_, err = other.Reserve(8)
	checkCoreError(t, "Reserve after Close", err, "user_ring_buffer__reserve", unix.EINVAL)
	if u.ring.FD() < 0 {
		t.Fatalf("user_rb FD after a producer's Close = %d", u.ring.FD())
	}
	sample := reserveFilled(t, "Reserve", 4, func() (*libbpf.UserRingBufferSample, error) { return rb.Reserve(24) })
	if err := rb.Submit(sample); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	if ret := u.drain(t, 0, 0); ret != 1 {
		t.Fatalf("drain after another producer's Close returned %d, want 1", ret)
	}
	want = append(want, userRingRecord{size: 24, drain: 2, head: userRingPatternHead(4, 24)})
	if got := u.records(t); !slices.Equal(got, want) {
		t.Fatalf("received %+v, want %+v", got, want)
	}

	// Closing the Object leaves the producer, whose mappings keep user_rb
	// alive.
	if err := u.obj.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	sample = reserveFilled(t, "Reserve after the Object's Close", 5, func() (*libbpf.UserRingBufferSample, error) { return rb.Reserve(8) })
	if err := rb.Submit(sample); err != nil {
		t.Fatalf("Submit after the Object's Close: %v", err)
	}
	if r, err := bpf.NewUserRingBuffer(u.ring); r != nil || !errors.Is(err, bpf.ErrClosed) {
		t.Errorf("NewUserRingBuffer of a closed Object's map = %v, %v; want ErrClosed", r, err)
	}

	pending := reserveFilled(t, "Reserve before Close", 6, func() (*libbpf.UserRingBufferSample, error) { return rb.Reserve(8) })
	rb.Close()
	rb.Close()
	_, err = rb.Reserve(8)
	checkCoreError(t, "Reserve after Close", err, "user_ring_buffer__reserve", unix.EINVAL)
	_, err = rb.ReserveBlocking(8, 0)
	checkCoreError(t, "ReserveBlocking after Close", err, "user_ring_buffer__reserve_blocking", unix.EINVAL)
	checkCoreError(t, "Submit after Close", rb.Submit(pending), "user_ring_buffer__submit", unix.EINVAL)
	checkCoreError(t, "Discard after Close", rb.Discard(pending), "user_ring_buffer__discard", unix.EINVAL)
}

// TestBufferNilReaders checks that a nil and a zero-value RingBuffer,
// PerfBuffer and UserRingBuffer are not closed but pass nil to the core:
// every method with an error result is the core EINVAL of its call, the
// descriptor accessors return -1 and BufferCnt 0, and Close is a no-op.
func TestBufferNilReaders(t *testing.T) {
	t.Parallel()

	sample := func([]byte) int { return 0 }
	for name, rb := range map[string]*bpf.RingBuffer{"nil": nil, "zero": {}} {
		rb.Close()
		rb.Close()
		_, err := rb.Poll(0)
		checkCoreError(t, name+" RingBuffer.Poll", err, "ring_buffer__poll", unix.EINVAL)
		_, err = rb.Consume()
		checkCoreError(t, name+" RingBuffer.Consume", err, "ring_buffer__consume", unix.EINVAL)
		_, err = rb.ConsumeN(1)
		checkCoreError(t, name+" RingBuffer.ConsumeN", err, "ring_buffer__consume_n", unix.EINVAL)
		checkCoreError(t, name+" RingBuffer.Add", rb.Add(nil, sample), "ring_buffer__add", unix.EINVAL)
		if fd := rb.EpollFD(); fd != -1 {
			t.Errorf("%s RingBuffer.EpollFD = %d, want -1", name, fd)
		}
	}

	for name, pb := range map[string]*bpf.PerfBuffer{"nil": nil, "zero": {}} {
		pb.Close()
		pb.Close()
		_, err := pb.Poll(0)
		checkCoreError(t, name+" PerfBuffer.Poll", err, "perf_buffer__poll", unix.EINVAL)
		checkCoreError(t, name+" PerfBuffer.Consume", pb.Consume(), "perf_buffer__consume", unix.EINVAL)
		checkCoreError(t, name+" PerfBuffer.ConsumeBuffer", pb.ConsumeBuffer(0), "perf_buffer__consume_buffer", unix.EINVAL)
		fd, err := pb.BufferFD(0)
		checkCoreError(t, name+" PerfBuffer.BufferFD", err, "perf_buffer__buffer_fd", unix.EINVAL)
		buf, size, err := pb.Buffer(0)
		checkCoreError(t, name+" PerfBuffer.Buffer", err, "perf_buffer__buffer", unix.EINVAL)
		if fd != -1 || buf != nil || size != 0 || pb.BufferCnt() != 0 || pb.EpollFD() != -1 {
			t.Errorf("%s PerfBuffer: BufferFD %d, Buffer %d bytes of %d, BufferCnt %d, EpollFD %d",
				name, fd, len(buf), size, pb.BufferCnt(), pb.EpollFD())
		}
	}

	for name, rb := range map[string]*bpf.UserRingBuffer{"nil": nil, "zero": {}} {
		rb.Close()
		rb.Close()
		sample, err := rb.Reserve(8)
		checkCoreError(t, name+" UserRingBuffer.Reserve", err, "user_ring_buffer__reserve", unix.EINVAL)
		if sample != nil {
			t.Errorf("%s UserRingBuffer.Reserve returned a sample", name)
		}
		_, err = rb.ReserveBlocking(8, 0)
		checkCoreError(t, name+" UserRingBuffer.ReserveBlocking", err, "user_ring_buffer__reserve_blocking", unix.EINVAL)
		checkCoreError(t, name+" UserRingBuffer.Submit", rb.Submit(nil), "user_ring_buffer__submit", unix.EINVAL)
		checkCoreError(t, name+" UserRingBuffer.Discard", rb.Discard(nil), "user_ring_buffer__discard", unix.EINVAL)
	}
}

// TestBufferMapErrors checks the Map rules of the constructors and Add
// without the kernel's maps. A nil Map and a Map before Load, which has
// no descriptor, go to the core as -1: the core EINVAL for the ring and
// perf buffers, and for the user ring buffer the error the core returns
// for -1, which hands it to the kernel as libbpf does. A Map of a closed
// Object is ErrClosed, before the core sees a nil callback or a bad page
// count.
func TestBufferMapErrors(t *testing.T) {
	t.Parallel()

	sample := func([]byte) int { return 0 }
	_, coreUserErr := libbpf.UserRingBufferNew(-1, nil)
	var wantUser *libbpf.Error
	if !errors.As(coreUserErr, &wantUser) {
		t.Fatalf("libbpf.UserRingBufferNew(-1) = %v, want a core error", coreUserErr)
	}
	checkUserNew := func(what string, rb *bpf.UserRingBuffer, err error) {
		t.Helper()
		if rb != nil {
			t.Errorf("%s returned a producer", what)
		}
		checkCoreError(t, what, err, wantUser.Op, wantUser.Errno)
	}

	rb, err := bpf.NewRingBuffer(nil, sample)
	if rb != nil {
		t.Error("NewRingBuffer of a nil Map returned a reader")
	}
	checkCoreError(t, "NewRingBuffer of a nil Map", err, "ring_buffer__new", unix.EINVAL)
	pb, err := bpf.NewPerfBuffer(nil, 8, nil, nil, nil)
	if pb != nil {
		t.Error("NewPerfBuffer of a nil Map returned a reader")
	}
	checkCoreError(t, "NewPerfBuffer of a nil Map", err, "perf_buffer__new", unix.EINVAL)
	urb, err := bpf.NewUserRingBuffer(nil)
	checkUserNew("NewUserRingBuffer of a nil Map", urb, err)

	ringObj := openObject(t, ringbufObject)
	perfObj := openObject(t, perfbufObject)
	userObj := openObject(t, userRingbufObject)
	events, perfEvents, userRB := ringObj.Map("events"), perfObj.Map("events"), userObj.Map("user_rb")
	if events.FD() != -1 || perfEvents.FD() != -1 || userRB.FD() != -1 {
		t.Fatalf("map FDs before Load = %d, %d and %d, want -1", events.FD(), perfEvents.FD(), userRB.FD())
	}
	rb, err = bpf.NewRingBuffer(events, sample)
	if rb != nil {
		t.Error("NewRingBuffer before Load returned a reader")
	}
	checkCoreError(t, "NewRingBuffer before Load", err, "ring_buffer__new", unix.EINVAL)
	checkCoreError(t, "nil RingBuffer.Add before Load", (*bpf.RingBuffer)(nil).Add(events, sample), "ring_buffer__add", unix.EINVAL)
	pb, err = bpf.NewPerfBuffer(perfEvents, 8, nil, nil, nil)
	if pb != nil {
		t.Error("NewPerfBuffer before Load returned a reader")
	}
	checkCoreError(t, "NewPerfBuffer before Load", err, "perf_buffer__new", unix.EINVAL)
	urb, err = bpf.NewUserRingBuffer(userRB)
	checkUserNew("NewUserRingBuffer before Load", urb, err)

	for _, obj := range []*bpf.Object{ringObj, perfObj, userObj} {
		if err := obj.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
	}
	for name, err := range map[string]error{
		"NewRingBuffer": func() error {
			r, err := bpf.NewRingBuffer(events, sample)
			if r != nil {
				return errors.New("returned a reader")
			}
			return err
		}(),
		"NewRingBuffer with a nil callback": func() error {
			r, err := bpf.NewRingBuffer(events, nil)
			if r != nil {
				return errors.New("returned a reader")
			}
			return err
		}(),
		"nil RingBuffer.Add":        (*bpf.RingBuffer)(nil).Add(events, sample),
		"zero-value RingBuffer.Add": (&bpf.RingBuffer{}).Add(events, nil),
		"NewPerfBuffer": func() error {
			p, err := bpf.NewPerfBuffer(perfEvents, 8, nil, nil, nil)
			if p != nil {
				return errors.New("returned a reader")
			}
			return err
		}(),
		"NewPerfBuffer with 3 pages": func() error {
			p, err := bpf.NewPerfBuffer(perfEvents, 3, nil, nil, nil)
			if p != nil {
				return errors.New("returned a reader")
			}
			return err
		}(),
		"NewUserRingBuffer": func() error {
			r, err := bpf.NewUserRingBuffer(userRB)
			if r != nil {
				return errors.New("returned a producer")
			}
			return err
		}(),
	} {
		if !errors.Is(err, bpf.ErrClosed) {
			t.Errorf("%s of a closed Object's map = %v, want ErrClosed", name, err)
		}
	}
}
