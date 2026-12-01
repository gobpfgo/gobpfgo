// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// fakeRingSize is the data size of the stand-in rings: one page on every
// machine the port runs on, and small enough to fill with a few records.
const fakeRingSize = 4096

// newFakeUserRing builds a UserRingBuffer over anonymous memory instead of
// a map: a writable consumer page, so the test can play the kernel, and a
// producer page followed by twice the data size, whose two halves are not
// aliased. It has an epoll instance with nothing registered, so a wait
// sleeps for its whole timeout.
func newFakeUserRing(t *testing.T) *UserRingBuffer {
	t.Helper()

	page := os.Getpagesize()
	consumer := mmapAnon(t, page)
	producer := mmapAnon(t, page+2*fakeRingSize)
	epollFD, err := unix.EpollCreate1(unix.EPOLL_CLOEXEC)
	mustSucceed(t, "epoll_create1", err)

	rb := &UserRingBuffer{
		mapFD:    -1,
		epollFD:  epollFD,
		pageSize: page,
		mask:     fakeRingSize - 1,
		consumer: consumer,
		producer: producer,
		data:     producer[page:],
		events:   make([]unix.EpollEvent, 1),
		live:     true,
	}
	t.Cleanup(func() { UserRingBufferFree(rb) })
	return rb
}

func mmapAnon(t *testing.T, size int) []byte {
	t.Helper()

	b, err := unix.Mmap(-1, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON)
	mustSucceed(t, "mmap", err)
	return b
}

// setPositions puts the stand-in ring's producer and consumer at pos, as
// if the kernel had consumed everything up to it.
func setPositions(rb *UserRingBuffer, pos uint64) {
	binary.NativeEndian.PutUint64(rb.producer, pos)
	binary.NativeEndian.PutUint64(rb.consumer, pos)
}

func producerPos(rb *UserRingBuffer) uint64 {
	return binary.NativeEndian.Uint64(rb.producer)
}

// headerAt returns the length word and the pad word of the header at off.
func headerAt(rb *UserRingBuffer, off uint64) (uint32, uint32) {
	return binary.NativeEndian.Uint32(rb.data[off:]), binary.NativeEndian.Uint32(rb.data[off+4:])
}

// checkUserRingError requires err to be an *Error of op with errno.
func checkUserRingError(t *testing.T, what string, err error, op string, errno unix.Errno) {
	t.Helper()

	var lerr *Error
	if !errors.As(err, &lerr) || lerr.Op != op || lerr.Errno != errno {
		t.Errorf("%s: got %v, want a %s error with %v", what, err, op, errno)
	}
}

// reserveOK reserves size bytes and fails the test on an error.
func reserveOK(t *testing.T, rb *UserRingBuffer, size uint32) *UserRingBufferSample {
	t.Helper()

	sample, err := UserRingBufferReserve(rb, size)
	mustSucceed(t, "reserve", err)
	return sample
}

// TestUserRingBufferReserveLayout checks the record layout: an 8-byte
// header at the producer position holding the size with the busy bit and a
// zero pad, the data right after it, exactly the reserved size long and
// with no spare capacity, and the producer moved by the size plus the
// header rounded up to 8 bytes.
func TestUserRingBufferReserveLayout(t *testing.T) {
	rb := newFakeUserRing(t)
	binary.NativeEndian.PutUint32(rb.data[4:], 0xffffffff)

	var pos uint64
	for _, size := range []uint32{1, 13, 0, 24, 64} {
		sample := reserveOK(t, rb, size)
		if length, pad := headerAt(rb, pos); length != size|ringbufBusyBit || pad != 0 {
			t.Errorf("size %d: header at %d = %#x %#x, want %#x 0", size, pos, length, pad, size|ringbufBusyBit)
		}
		if len(sample.Data) != int(size) || cap(sample.Data) != int(size) {
			t.Errorf("size %d: data len %d cap %d", size, len(sample.Data), cap(sample.Data))
		}
		if sample.offset != pos+8 || sample.offset%8 != 0 {
			t.Errorf("size %d: data at %d, want %d", size, sample.offset, pos+8)
		}
		for i := range sample.Data {
			sample.Data[i] = byte(size + uint32(i))
		}
		if size > 0 && rb.data[pos+8+uint64(size)-1] != byte(2*size-1) {
			t.Errorf("size %d: a write through Data did not reach the ring", size)
		}

		pos += uint64(ringRecordLen(int(size)))
		if got := producerPos(rb); got != pos {
			t.Errorf("size %d: producer %d, want %d", size, got, pos)
		}
	}
}

// TestUserRingBufferReserveRefusals checks the sizes refused before the
// free space is looked at, the E2BIG of a record larger than the ring and
// the ENOSPC of one larger than the free space; a refusal moves nothing.
func TestUserRingBufferReserveRefusals(t *testing.T) {
	const op = "user_ring_buffer__reserve"
	rb := newFakeUserRing(t)

	for _, size := range []uint32{ringbufBusyBit, ringbufDiscardBit | 8, fakeRingSize - 7, fakeRingSize} {
		_, err := UserRingBufferReserve(rb, size)
		checkUserRingError(t, fmt.Sprintf("size %#x", size), err, op, unix.E2BIG)
	}

	full := reserveOK(t, rb, fakeRingSize-8)
	_, err := UserRingBufferReserve(rb, 0)
	checkUserRingError(t, "a full ring", err, op, unix.ENOSPC)
	if got := producerPos(rb); got != fakeRingSize {
		t.Fatalf("producer %d after the refusals, want %d", got, fakeRingSize)
	}
	mustSucceed(t, "submit", UserRingBufferSubmit(rb, full))

	// The kernel consumed 16 bytes: a 9-byte record needs 24, an 8-byte
	// one exactly 16.
	binary.NativeEndian.PutUint64(rb.consumer, 16)
	_, err = UserRingBufferReserve(rb, 9)
	checkUserRingError(t, "a record larger than the free space", err, op, unix.ENOSPC)
	reserveOK(t, rb, 8)
}

// TestUserRingBufferReserveWrap checks records around the end of the ring:
// a header in the last 8 bytes puts the data at offset 0, a header 16 bytes
// before the end puts it 8 bytes before the end, running into the second
// mapping, and the commit finds each header again from the data offset.
// The positions keep counting past 32 bits.
func TestUserRingBufferReserveWrap(t *testing.T) {
	for _, tc := range []struct {
		name   string
		pos    uint64
		size   uint32
		header uint64
		data   uint64
	}{
		{"header ends the ring", fakeRingSize - 8, 24, fakeRingSize - 8, 0},
		{"data crosses the end", fakeRingSize - 16, 40, fakeRingSize - 16, fakeRingSize - 8},
		{"positions past 32 bits", 1<<32 + fakeRingSize - 8, 8, fakeRingSize - 8, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rb := newFakeUserRing(t)
			setPositions(rb, tc.pos)

			sample := reserveOK(t, rb, tc.size)
			if sample.offset != tc.data {
				t.Errorf("data at %d, want %d", sample.offset, tc.data)
			}
			if length, _ := headerAt(rb, tc.header); length != tc.size|ringbufBusyBit {
				t.Errorf("header at %d = %#x, want %#x", tc.header, length, tc.size|ringbufBusyBit)
			}
			if got, want := producerPos(rb), tc.pos+uint64(ringRecordLen(int(tc.size))); got != want {
				t.Errorf("producer %d, want %d", got, want)
			}

			mustSucceed(t, "submit", UserRingBufferSubmit(rb, sample))
			if length, _ := headerAt(rb, tc.header); length != tc.size {
				t.Errorf("header at %d after submit = %#x, want %#x", tc.header, length, tc.size)
			}
		})
	}
}

// TestUserRingBufferCommit checks submit and discard: the busy bit
// cleared, the discard bit set by discard only, the size kept, Data
// cleared, and EINVAL for a second commit, a sample of another buffer, nil
// arguments and a freed buffer.
func TestUserRingBufferCommit(t *testing.T) {
	const submitOp, discardOp = "user_ring_buffer__submit", "user_ring_buffer__discard"
	rb := newFakeUserRing(t)

	submitted, discarded := reserveOK(t, rb, 5), reserveOK(t, rb, 17)
	mustSucceed(t, "submit", UserRingBufferSubmit(rb, submitted))
	mustSucceed(t, "discard", UserRingBufferDiscard(rb, discarded))
	if length, _ := headerAt(rb, 0); length != 5 {
		t.Errorf("submitted header = %#x, want 5", length)
	}
	if length, _ := headerAt(rb, 16); length != 17|ringbufDiscardBit {
		t.Errorf("discarded header = %#x, want %#x", length, 17|ringbufDiscardBit)
	}
	if submitted.Data != nil || discarded.Data != nil {
		t.Error("Data still set after the commit")
	}

	checkUserRingError(t, "second submit", UserRingBufferSubmit(rb, submitted), submitOp, unix.EINVAL)
	checkUserRingError(t, "discard after submit", UserRingBufferDiscard(rb, submitted), discardOp, unix.EINVAL)
	checkUserRingError(t, "submit after discard", UserRingBufferSubmit(rb, discarded), submitOp, unix.EINVAL)
	if length, _ := headerAt(rb, 0); length != 5 {
		t.Errorf("submitted header after the refusals = %#x, want 5", length)
	}

	other := newFakeUserRing(t)
	pending := reserveOK(t, rb, 8)
	checkUserRingError(t, "sample of another buffer", UserRingBufferSubmit(other, pending), submitOp, unix.EINVAL)
	checkUserRingError(t, "nil sample", UserRingBufferSubmit(rb, nil), submitOp, unix.EINVAL)
	checkUserRingError(t, "nil buffer", UserRingBufferDiscard(nil, pending), discardOp, unix.EINVAL)
	if length, _ := headerAt(rb, 48); length != 8|ringbufBusyBit {
		t.Errorf("refused sample's header = %#x, want it still busy", length)
	}

	UserRingBufferFree(rb)
	checkUserRingError(t, "submit after free", UserRingBufferSubmit(rb, pending), submitOp, unix.EINVAL)
}

// TestUserRingBufferFreed checks that a nil, freed or zero-value buffer
// refuses every call with EINVAL, that free is idempotent, and that freeing
// a zero value closes nothing, although its epoll descriptor field is 0.
func TestUserRingBufferFreed(t *testing.T) {
	rb := newFakeUserRing(t)
	UserRingBufferFree(rb)
	UserRingBufferFree(rb)
	UserRingBufferFree(nil)
	if rb.consumer != nil || rb.producer != nil || rb.data != nil || rb.epollFD != -1 {
		t.Fatalf("freed buffer keeps its mappings or epoll descriptor %d", rb.epollFD)
	}

	zero := &UserRingBuffer{}
	_, stdinErr := unix.FcntlInt(0, unix.F_GETFD, 0)
	UserRingBufferFree(zero)
	if _, err := unix.FcntlInt(0, unix.F_GETFD, 0); stdinErr == nil && err != nil {
		t.Fatalf("freeing a zero value closed descriptor 0: %v", err)
	}
	checkUserRingError(t, "submit to a zero value", UserRingBufferSubmit(zero, &UserRingBufferSample{rb: zero}), "user_ring_buffer__submit", unix.EINVAL)

	for _, buf := range []*UserRingBuffer{nil, rb, zero} {
		_, err := UserRingBufferReserve(buf, 8)
		checkUserRingError(t, "reserve", err, "user_ring_buffer__reserve", unix.EINVAL)
		_, err = UserRingBufferReserveBlocking(buf, 8, 0)
		checkUserRingError(t, "reserve_blocking", err, "user_ring_buffer__reserve_blocking", unix.EINVAL)
	}
}

// TestUserRingBufferBlockingStandIn checks the blocking reservation on a
// stand-in ring: a negative timeout other than -1, including 1<<31, whose
// low 32 bits are math.MinInt32, and a size that cannot fit are refused at
// once, a full ring with no time returns ENOSPC at once, as it does for
// 1<<32, whose low 32 bits are 0, and with a timeout it waits that long,
// finds no wakeup and returns ENOSPC from its last attempt. 1<<32 - 1,
// whose low 32 bits are -1, waits for one wakeup and returns ENOSPC from
// its last attempt, as -1 does.
func TestUserRingBufferBlockingStandIn(t *testing.T) {
	const op = "user_ring_buffer__reserve_blocking"
	rb := newFakeUserRing(t)

	_, err := UserRingBufferReserveBlocking(rb, 8, -2)
	checkUserRingError(t, "timeout -2", err, op, unix.EINVAL)
	_, err = UserRingBufferReserveBlocking(rb, 8, 1<<31)
	checkUserRingError(t, "timeout 1<<31, math.MinInt32 in 32 bits", err, op, unix.EINVAL)
	_, err = UserRingBufferReserveBlocking(rb, fakeRingSize, 1000)
	checkUserRingError(t, "size larger than the ring", err, op, unix.E2BIG)

	reserveOK(t, rb, fakeRingSize-8)
	_, err = UserRingBufferReserveBlocking(rb, 0, 0)
	checkUserRingError(t, "timeout 0", err, op, unix.ENOSPC)
	_, err = reserveBlockingWithin(t, time.Second, rb, 0, 1<<32)
	checkUserRingError(t, "timeout 1<<32, 0 in 32 bits", err, op, unix.ENOSPC)

	start := time.Now()
	_, err = UserRingBufferReserveBlocking(rb, 0, 50)
	checkUserRingError(t, "timeout 50", err, op, unix.ENOSPC)
	if elapsed := time.Since(start); elapsed < 50*time.Millisecond {
		t.Errorf("timeout 50 returned after %v", elapsed)
	}

	// A wakeup registered on rb would end its waits above at once, so the
	// -1 case gets a ring of its own.
	woken := newFakeUserRing(t)
	reserveOK(t, woken, fakeRingSize-8)
	const delay = 50 * time.Millisecond
	wakeupFake(t, woken)(delay, func() {})
	start = time.Now()
	_, err = reserveBlockingWithin(t, 10*time.Second, woken, 0, 1<<32-1)
	checkUserRingError(t, "timeout 1<<32 - 1, -1 in 32 bits", err, op, unix.ENOSPC)
	if elapsed := time.Since(start); elapsed < delay {
		t.Errorf("timeout 1<<32 - 1 returned after %v, before the wakeup at %v", elapsed, delay)
	}
}

// maxEINTRRetries bounds the retries of reserveBlockingRetryEINTR, so a
// signal storm fails the test instead of hanging it.
const maxEINTRRetries = 10

// reserveBlockingRetryEINTR calls UserRingBufferReserveBlocking and, while
// it returns EINTR, which libbpf returns from an interrupted epoll_wait as
// the port does, calls it again, at most maxEINTRRetries more times. An
// interrupted epoll_wait leaves the eventfd's count alone, so a retry still
// sees a wakeup that came before or during the interrupted wait.
func reserveBlockingRetryEINTR(rb *UserRingBuffer, size uint32, timeoutMS int) (*UserRingBufferSample, error) {
	sample, err := UserRingBufferReserveBlocking(rb, size, timeoutMS)
	for try := 0; try < maxEINTRRetries && errors.Is(err, unix.EINTR); try++ {
		sample, err = UserRingBufferReserveBlocking(rb, size, timeoutMS)
	}
	return sample, err
}

// reserveBlockingWithin runs reserveBlockingRetryEINTR in a goroutine and
// fails the test if it has not returned within limit, so a reservation that
// waits longer than it should fails instead of hanging the test.
func reserveBlockingWithin(t *testing.T, limit time.Duration, rb *UserRingBuffer, size uint32, timeoutMS int) (*UserRingBufferSample, error) {
	t.Helper()

	type result struct {
		sample *UserRingBufferSample
		err    error
	}
	done := make(chan result, 1)
	go func() {
		sample, err := reserveBlockingRetryEINTR(rb, size, timeoutMS)
		done <- result{sample, err}
	}()
	select {
	case r := <-done:
		return r.sample, r.err
	case <-time.After(limit):
		t.Fatalf("reserve_blocking with timeout %d still waiting after %v", timeoutMS, limit)
		return nil, nil
	}
}

// wakeupFake registers an eventfd with the stand-in ring's epoll instance
// and returns a function that, after delay, runs free and then signals the
// eventfd in a goroutine, as the kernel's drain frees space and then wakes
// the producer. The test's cleanup waits for every such goroutine before it
// closes the eventfd and newFakeUserRing's cleanup frees rb: the wakeup
// reaches the reservation only through the eventfd and epoll, which the
// race detector cannot see, and a reservation that returns before the
// wakeup would otherwise leave the goroutine writing to a freed ring.
func wakeupFake(t *testing.T, rb *UserRingBuffer) func(delay time.Duration, free func()) {
	t.Helper()

	efd, err := unix.Eventfd(0, unix.EFD_CLOEXEC)
	mustSucceed(t, "eventfd", err)
	t.Cleanup(func() { unix.Close(efd) })
	event := unix.EpollEvent{Events: unix.EPOLLIN, Fd: int32(efd)}
	mustSucceed(t, "epoll add", unix.EpollCtl(rb.epollFD, unix.EPOLL_CTL_ADD, efd, &event))

	// Cleanups run last registered first, so the wait comes before both.
	var wg sync.WaitGroup
	t.Cleanup(wg.Wait)

	return func(delay time.Duration, free func()) {
		wg.Go(func() {
			time.Sleep(delay)
			free()
			_, _ = unix.Write(efd, binary.NativeEndian.AppendUint64(nil, 1))
		})
	}
}

// TestUserRingBufferBlockingStandInWakeup checks the wakeup path on a
// stand-in ring: with a timeout, a wakeup after the kernel freed enough
// space returns the record before the timeout; with -1, one wakeup that
// freed too little space returns ENOSPC instead of waiting again. A signal
// can interrupt either wait with EINTR, which the call returns as libbpf
// does, so both retry it; see reserveBlockingRetryEINTR.
func TestUserRingBufferBlockingStandInWakeup(t *testing.T) {
	t.Run("timeout", func(t *testing.T) {
		rb := newFakeUserRing(t)
		reserveOK(t, rb, fakeRingSize-8)
		wake := wakeupFake(t, rb)

		wake(20*time.Millisecond, func() { binary.NativeEndian.PutUint64(rb.consumer, fakeRingSize) })
		start := time.Now()
		sample, err := reserveBlockingRetryEINTR(rb, 8, 5000)
		mustSucceed(t, "reserve after the wakeup", err)
		if elapsed := time.Since(start); elapsed >= 5*time.Second {
			t.Errorf("woken reservation took %v", elapsed)
		}
		if sample.offset != 8 {
			t.Errorf("record data at %d, want 8 after the wrap", sample.offset)
		}
	})

	t.Run("no time limit", func(t *testing.T) {
		rb := newFakeUserRing(t)
		reserveOK(t, rb, fakeRingSize/2-8)
		reserveOK(t, rb, fakeRingSize/2-8)
		wake := wakeupFake(t, rb)

		wake(20*time.Millisecond, func() { binary.NativeEndian.PutUint64(rb.consumer, fakeRingSize/2) })
		_, err := reserveBlockingRetryEINTR(rb, fakeRingSize/2, -1)
		checkUserRingError(t, "one wakeup with too little space", err, "user_ring_buffer__reserve_blocking", unix.ENOSPC)
	})
}

// TestUserRingBufferNewBadDescriptor checks that a descriptor that is not
// open fails with the kernel's errno and libbpf's message, and that the
// failed call closes its epoll descriptor.
func TestUserRingBufferNewBadDescriptor(t *testing.T) {
	before := countOpenFDs(t)
	_, err := UserRingBufferNew(-1, nil)
	skipIfNotPermitted(t, err)

	var lerr *Error
	if !errors.As(err, &lerr) || lerr.Op != "user_ring_buffer__new" || (lerr.Errno != unix.EBADF && lerr.Errno != unix.EBADFD) {
		t.Fatalf("UserRingBufferNew(-1) = %v, want EBADF or EBADFD", err)
	}
	if want := "user ringbuf: failed to get map info for fd=-1: " + libbpfErrstr(lerr.Errno); lerr.Log != want {
		t.Errorf("log %q, want %q", lerr.Log, want)
	}
	if after := countOpenFDs(t); after != before {
		t.Errorf("%d descriptors open after the failed call, %d before", after, before)
	}
}

func countOpenFDs(t *testing.T) int {
	t.Helper()

	entries, err := os.ReadDir("/proc/self/fd")
	mustSucceed(t, "read /proc/self/fd", err)
	return len(entries)
}
