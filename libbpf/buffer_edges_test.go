// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"encoding/binary"
	"errors"
	"math"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// TestEpollTimeout checks the conversion of a Go timeout to the kernel's
// 32-bit one: values that fit stay, and larger ones keep their low 32 bits,
// as a C caller's value does in libbpf's int timeout_ms.
func TestEpollTimeout(t *testing.T) {
	for _, tt := range []struct{ in, want int }{
		{0, 0},
		{50, 50},
		{-1, -1},
		{math.MaxInt32, math.MaxInt32},
		{math.MinInt32, math.MinInt32},
		{1 << 31, math.MinInt32},
		{1 << 32, 0},
		{1<<32 - 1, -1},
		{1<<32 + 50, 50},
		{-1 << 32, 0},
	} {
		if got := epollTimeout(tt.in); got != tt.want {
			t.Errorf("epollTimeout(%d) = %d, want %d", tt.in, got, tt.want)
		}
	}
}

// TestRingBufferZeroValue checks that a nil, zero-value or freed
// RingBuffer refuses every call with EINVAL, and that freeing a zero value
// leaves descriptor 0, its epoll field, open.
func TestRingBufferZeroValue(t *testing.T) {
	zero := &RingBuffer{}
	checkFD0Kept(t, func() { RingBufferFree(zero) })
	freed, _ := newStandInRingBuffer(t)
	RingBufferFree(freed)
	RingBufferFree(freed)
	RingBufferFree(nil)

	sample := func(any, []byte) int { return 0 }
	for _, rb := range []*RingBuffer{nil, zero, freed} {
		_, err := RingBufferPoll(rb, 0)
		checkUserRingError(t, "poll", err, "ring_buffer__poll", unix.EINVAL)
		_, err = RingBufferConsume(rb)
		checkUserRingError(t, "consume", err, "ring_buffer__consume", unix.EINVAL)
		_, err = RingBufferConsumeN(rb, 1)
		checkUserRingError(t, "consume_n", err, "ring_buffer__consume_n", unix.EINVAL)
		checkUserRingError(t, "add", RingBufferAdd(rb, 0, sample, nil), "ring_buffer__add", unix.EINVAL)
		if fd := RingBufferEpollFD(rb); fd != -1 {
			t.Errorf("RingBufferEpollFD = %d, want -1", fd)
		}
	}
}

// TestRingBufferPollTimeout polls a stand-in ring buffer with timeouts
// past 32 bits, which keep their low 32 bits: 1<<32 does not wait, 1<<32 +
// 30 waits 30 ms, and 1<<32 - 1 blocks until a wakeup. The kernel's int
// timeout would cut the value the same way, so this checks what a caller
// sees; TestEpollTimeout checks the port's own conversion.
func TestRingBufferPollTimeout(t *testing.T) {
	rb, wake := newStandInRingBuffer(t)
	checkPollTimeouts(t, wake, func(timeoutMS int) error {
		_, err := RingBufferPoll(rb, timeoutMS)
		return err
	})
}

// TestPerfBufferZeroValue checks that a nil, zero-value or freed
// PerfBuffer refuses every call with EINVAL, and that freeing a zero value
// leaves descriptor 0, its epoll field, open.
func TestPerfBufferZeroValue(t *testing.T) {
	zero := &PerfBuffer{}
	checkFD0Kept(t, func() { PerfBufferFree(zero) })
	freed, _ := newStandInPerfBuffer(t)
	PerfBufferFree(freed)
	PerfBufferFree(freed)
	PerfBufferFree(nil)

	for _, pb := range []*PerfBuffer{nil, zero, freed} {
		_, err := PerfBufferPoll(pb, 0)
		checkUserRingError(t, "poll", err, "perf_buffer__poll", unix.EINVAL)
		checkUserRingError(t, "consume", PerfBufferConsume(pb), "perf_buffer__consume", unix.EINVAL)
		checkUserRingError(t, "consume_buffer", PerfBufferConsumeBuffer(pb, 0), "perf_buffer__consume_buffer", unix.EINVAL)
		_, err = PerfBufferBufferFD(pb, 0)
		checkUserRingError(t, "buffer_fd", err, "perf_buffer__buffer_fd", unix.EINVAL)
		_, _, err = PerfBufferBuffer(pb, 0)
		checkUserRingError(t, "buffer", err, "perf_buffer__buffer", unix.EINVAL)
		if fd := PerfBufferEpollFD(pb); fd != -1 {
			t.Errorf("PerfBufferEpollFD = %d, want -1", fd)
		}
		if n := PerfBufferBufferCnt(pb); n != 0 {
			t.Errorf("PerfBufferBufferCnt = %d, want 0", n)
		}
	}
}

// TestPerfBufferPollTimeout polls a stand-in perf buffer with the
// timeouts of TestRingBufferPollTimeout.
func TestPerfBufferPollTimeout(t *testing.T) {
	pb, wake := newStandInPerfBuffer(t)
	checkPollTimeouts(t, wake, func(timeoutMS int) error {
		_, err := PerfBufferPoll(pb, timeoutMS)
		return err
	})
}

// checkFD0Kept runs free, which must leave descriptor 0 open. When the
// test runs without standard input, /dev/null takes descriptor 0 for the
// check.
func checkFD0Kept(t *testing.T, free func()) {
	t.Helper()

	if _, err := unix.FcntlInt(0, unix.F_GETFD, 0); err != nil {
		fd, err := unix.Open("/dev/null", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		mustSucceed(t, "open /dev/null", err)
		defer unix.Close(fd)
		if fd != 0 {
			t.Fatalf("/dev/null opened on descriptor %d, not 0", fd)
		}
	}
	free()
	if _, err := unix.FcntlInt(0, unix.F_GETFD, 0); err != nil {
		t.Fatalf("free closed descriptor 0: %v", err)
	}
}

// standInEpoll returns an epoll instance with one eventfd registered, as
// event index 0, and a function that signals the eventfd in a goroutine
// after a delay. The stand-in readers have no rings at index 0, so a wakeup
// consumes nothing. The test's cleanup waits for every such goroutine before
// it closes the eventfd, as wakeupFake's does: the wakeup reaches the poll
// only through the eventfd and epoll, and a poll that returns or fails
// before the wakeup would otherwise leave the goroutine writing to a closed
// descriptor, or to one the process has reused.
func standInEpoll(t *testing.T) (int, func(time.Duration)) {
	t.Helper()

	epollFD, err := unix.EpollCreate1(unix.EPOLL_CLOEXEC)
	mustSucceed(t, "epoll_create1", err)
	efd, err := unix.Eventfd(0, unix.EFD_CLOEXEC)
	mustSucceed(t, "eventfd", err)
	t.Cleanup(func() { unix.Close(efd) })
	event := unix.EpollEvent{Events: unix.EPOLLIN, Fd: 0}
	mustSucceed(t, "epoll add", unix.EpollCtl(epollFD, unix.EPOLL_CTL_ADD, efd, &event))

	// Cleanups run last registered first, so the wait comes before the close.
	var wg sync.WaitGroup
	t.Cleanup(wg.Wait)

	return epollFD, func(delay time.Duration) {
		wg.Go(func() {
			time.Sleep(delay)
			_, _ = unix.Write(efd, binary.NativeEndian.AppendUint64(nil, 1))
		})
	}
}

// newStandInRingBuffer returns a live RingBuffer without rings over
// standInEpoll's epoll instance, and the instance's wakeup.
func newStandInRingBuffer(t *testing.T) (*RingBuffer, func(time.Duration)) {
	t.Helper()

	epollFD, wake := standInEpoll(t)
	rb := &RingBuffer{epollFD: epollFD, events: make([]unix.EpollEvent, 1), live: true}
	t.Cleanup(func() { RingBufferFree(rb) })
	return rb, wake
}

// newStandInPerfBuffer returns a live PerfBuffer without CPU buffers over
// standInEpoll's epoll instance, and the instance's wakeup.
func newStandInPerfBuffer(t *testing.T) (*PerfBuffer, func(time.Duration)) {
	t.Helper()

	epollFD, wake := standInEpoll(t)
	pb := &PerfBuffer{mapFD: -1, epollFD: epollFD, events: make([]unix.EpollEvent, 1), live: true}
	t.Cleanup(func() { PerfBufferFree(pb) })
	return pb, wake
}

// checkPollTimeouts runs poll with timeouts past 32 bits: 1<<32 must return
// at once, 1<<32 + 30 after 30 ms, and 1<<32 - 1, which is -1, only after
// wake signals the epoll instance 50 ms later.
func checkPollTimeouts(t *testing.T, wake func(time.Duration), poll func(timeoutMS int) error) {
	t.Helper()

	for _, tt := range []struct {
		name      string
		timeoutMS int
		wakeAfter time.Duration
		min, max  time.Duration
	}{
		{"1<<32", 1 << 32, 0, 0, time.Second},
		{"1<<32 + 30", 1<<32 + 30, 0, 30 * time.Millisecond, 5 * time.Second},
		{"1<<32 - 1", 1<<32 - 1, 50 * time.Millisecond, 50 * time.Millisecond, 5 * time.Second},
	} {
		start := time.Now()
		if tt.wakeAfter > 0 {
			wake(tt.wakeAfter)
		}
		var err error
		for {
			err = poll(tt.timeoutMS)
			if !errors.Is(err, unix.EINTR) {
				break
			}
		}
		if err != nil {
			t.Fatalf("poll with timeout %s: %v", tt.name, err)
		}
		if elapsed := time.Since(start); elapsed < tt.min || elapsed > tt.max {
			t.Errorf("poll with timeout %s returned after %v, want between %v and %v", tt.name, elapsed, tt.min, tt.max)
		}
	}
}

// TestRingBufferOverwriteRefused checks that a reader holding a
// BPF_F_RB_OVERWRITE ring refuses poll, consume and consume_n with
// EOPNOTSUPP before it waits or consumes any ring: the record queued in the
// ring before it stays queued, and consume_n of 0 still reports the
// refusal. Without the overwrite ring, consume_n of 0 leaves the record
// queued and consume reads it, so the stand-in ring is consumable.
func TestRingBufferOverwriteRefused(t *testing.T) {
	rb, _ := newStandInRingBuffer(t)
	// The stand-in rings are not mappings; drop them before RingBufferFree,
	// whose cleanup was registered first and so runs after this one.
	t.Cleanup(func() { rb.rings = nil })
	calls := 0
	sample := func(any, []byte) int {
		calls++
		return 0
	}
	queued := standInRing(sample, []byte{1, 2, 3, 4})
	rb.rings = []*ringBufferRing{queued, {overwrite: true, sampleFn: sample}}

	_, err := RingBufferPoll(rb, 200)
	checkUserRingError(t, "poll", err, "ring_buffer__poll", unix.EOPNOTSUPP)
	_, err = RingBufferConsume(rb)
	checkUserRingError(t, "consume", err, "ring_buffer__consume", unix.EOPNOTSUPP)
	for _, n := range []int{0, 1} {
		_, err = RingBufferConsumeN(rb, n)
		checkUserRingError(t, "consume_n", err, "ring_buffer__consume_n", unix.EOPNOTSUPP)
	}
	if calls != 0 || binary.NativeEndian.Uint64(queued.consumer) != 0 {
		t.Fatalf("refused calls consumed: %d callbacks, consumer position %d", calls, binary.NativeEndian.Uint64(queued.consumer))
	}

	rb.rings = rb.rings[:1]
	if n, err := RingBufferConsumeN(rb, 0); n != 0 || err != nil || calls != 0 {
		t.Fatalf("consume_n of 0 = %d, %v with %d callbacks, want 0, nil and none", n, err, calls)
	}
	if n, err := RingBufferConsume(rb); n != 1 || err != nil || calls != 1 {
		t.Fatalf("consume = %d, %v with %d callbacks, want 1, nil and one", n, err, calls)
	}
}

// standInRing returns a 16-byte ring in plain memory that holds one record
// with payload, at most 8 bytes, and the producer position after it.
func standInRing(sampleFn RingBufferSampleFunc, payload []byte) *ringBufferRing {
	const size = 16
	r := &ringBufferRing{
		mask:     size - 1,
		consumer: make([]byte, 8),
		producer: make([]byte, 8),
		data:     make([]byte, 2*size),
		sampleFn: sampleFn,
	}
	binary.NativeEndian.PutUint32(r.data, uint32(len(payload)))
	copy(r.data[ringbufHeaderSize:], payload)
	binary.NativeEndian.PutUint64(r.producer, uint64(ringRecordLen(len(payload))))
	return r
}

// TestRingBufferOverwriteMap creates a BPF_F_RB_OVERWRITE ring buffer map,
// which RingBufferNew accepts as libbpf's ring_buffer__new does, and checks
// that consuming it through callbacks is EOPNOTSUPP. It needs root and a
// kernel with overwrite ring buffers, and skips on a kernel that refuses the
// flag.
func TestRingBufferOverwriteMap(t *testing.T) {
	attr := &sys.MapCreateAttr{
		MapType:    uint32(BPF_MAP_TYPE_RINGBUF),
		MaxEntries: uint32(os.Getpagesize()),
		MapFlags:   sys.BPF_F_RB_OVERWRITE,
	}
	fd, err := sys.MapCreate(attr, nil)
	skipIfNotPermitted(t, err)
	if errors.Is(err, unix.EINVAL) {
		t.Skipf("the kernel has no overwrite ring buffers: %v", err)
	}
	if err != nil {
		t.Fatalf("create the overwrite ring buffer: %v", err)
	}
	defer unix.Close(fd)

	rb, err := RingBufferNew(fd, func(any, []byte) int { return 0 }, nil, nil)
	if err != nil {
		t.Fatalf("RingBufferNew: %v", err)
	}
	defer RingBufferFree(rb)
	_, err = RingBufferConsume(rb)
	checkUserRingError(t, "consume", err, "ring_buffer__consume", unix.EOPNOTSUPP)
	_, err = RingBufferPoll(rb, 0)
	checkUserRingError(t, "poll", err, "ring_buffer__poll", unix.EOPNOTSUPP)
}
