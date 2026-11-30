// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/ringbuf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: user_ring_buffer__new, user_ring_buffer__free, user_ring_buffer__reserve, user_ring_buffer__reserve_blocking, user_ring_buffer__submit, user_ring_buffer__discard

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"encoding/binary"
	"fmt"
	"math"
	"time"

	"github.com/gobpfgo/gobpfgo/internal/mmap"
	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// UserRingBufferOpts are the options of UserRingBufferNew. The C library
// has only a size field; the Go API takes the struct as is.
type UserRingBufferOpts struct{}

// UserRingBuffer produces records into a BPF_MAP_TYPE_USER_RINGBUF map,
// which a BPF program consumes with bpf_user_ringbuf_drain. The kernel owns
// the consumer position, mapped read-only; the process owns the producer
// position and the record headers. Reservations are not safe for concurrent
// use: callers with several producers must serialize UserRingBufferReserve
// and UserRingBufferReserveBlocking. UserRingBufferSubmit and
// UserRingBufferDiscard of different samples need no lock.
type UserRingBuffer struct {
	mapFD    int
	epollFD  int
	pageSize int
	mask     uint64
	consumer []byte // the consumer position page, read-only
	producer []byte // the producer position page and the data pages twice
	data     []byte // the data pages, mapped twice in a row
	events   []unix.EpollEvent
	live     bool // made by UserRingBufferNew and not freed
}

// UserRingBufferSample is a record reserved in a user ring buffer. Data is
// the record's bytes inside the ring, exactly the reserved size long and
// starting 8 bytes after the record's header, so it is 8-byte aligned. A
// record that wraps past the end of the ring is still one contiguous slice,
// because the data pages are mapped twice. Write the record through Data,
// then hand the sample to UserRingBufferSubmit or UserRingBufferDiscard
// exactly once; both set Data to nil. The bytes must not be used after
// either call or after UserRingBufferFree, which unmaps them. Commit the
// pointer the reservation returned and do not copy the sample: a copy
// keeps its own record of being committed, so committing it later would
// rewrite the header of whatever record then occupies the place.
type UserRingBufferSample struct {
	Data []byte

	rb     *UserRingBuffer
	offset uint64 // where Data starts in the data pages
	done   bool
}

// UserRingBufferNew maps mapFD, which must be a BPF_MAP_TYPE_USER_RINGBUF
// map, for producing records: the consumer position page read-only, the
// producer position page and the data pages, twice, read-write, and an epoll
// instance that waits for the kernel to free space. The map descriptor stays
// owned by the caller; the mappings keep the map alive until
// UserRingBufferFree. A descriptor that is not a map returns the kernel's
// errno, EBADFD for a closed one, and a map of another type returns EINVAL;
// the error's Log holds libbpf's message. opts may be nil.
func UserRingBufferNew(mapFD int, opts *UserRingBufferOpts) (*UserRingBuffer, error) {
	const op = "user_ring_buffer__new"

	rb := &UserRingBuffer{mapFD: -1, epollFD: -1, pageSize: unix.Getpagesize()}
	epollFD, err := unix.EpollCreate1(unix.EPOLL_CLOEXEC)
	if err != nil {
		errno := errnoFromError(err)
		return nil, &Error{Op: op, Errno: errno, Log: "user ringbuf: failed to create epoll instance: " + libbpfErrstr(errno)}
	}
	rb.epollFD = epollFD

	if err := rb.mapRing(op, mapFD); err != nil {
		rb.release()
		return nil, err
	}
	rb.live = true
	return rb, nil
}

// mapRing checks that mapFD is a user ring buffer, maps its pages and adds
// it to the epoll instance for EPOLLOUT, which the kernel reports while the
// ring is not full. release undoes whatever part of it succeeded.
func (rb *UserRingBuffer) mapRing(op string, mapFD int) error {
	info, err := sys.MapInfoByFD(mapFD)
	if err != nil {
		errno := errnoFromError(err)
		return &Error{Op: op, Errno: errno, Log: fmt.Sprintf("user ringbuf: failed to get map info for fd=%d: %s", mapFD, libbpfErrstr(errno))}
	}
	if BpfMapType(info.Type) != BPF_MAP_TYPE_USER_RINGBUF {
		return &Error{Op: op, Errno: unix.EINVAL, Log: fmt.Sprintf("user ringbuf: map fd=%d is not BPF_MAP_TYPE_USER_RINGBUF", mapFD)}
	}

	rb.mapFD = mapFD
	rb.mask = uint64(info.MaxEntries - 1)

	consumer, err := mmap.Map(mapFD, 0, rb.pageSize, unix.PROT_READ, unix.MAP_SHARED)
	if err != nil {
		errno := errnoFromError(err)
		return &Error{Op: op, Errno: errno, Log: fmt.Sprintf("user ringbuf: failed to mmap consumer page for map fd=%d: %s", mapFD, libbpfErrstr(errno))}
	}
	rb.consumer = consumer

	// The data pages are mapped twice, so a record that wraps around the
	// end of the ring is contiguous for its writer, as it is for the
	// kernel.
	mmapSize := uint64(rb.pageSize) + 2*uint64(info.MaxEntries)
	if mmapSize > math.MaxInt {
		return &Error{Op: op, Errno: unix.E2BIG, Log: fmt.Sprintf("user ringbuf: ring buf size (%d) is too big", info.MaxEntries)}
	}
	producer, err := mmap.Map(mapFD, int64(rb.pageSize), int(mmapSize), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		errno := errnoFromError(err)
		return &Error{Op: op, Errno: errno, Log: fmt.Sprintf("user ringbuf: failed to mmap data pages for map fd=%d: %s", mapFD, libbpfErrstr(errno))}
	}
	rb.producer = producer
	rb.data = producer[rb.pageSize:]

	event := unix.EpollEvent{Events: unix.EPOLLOUT}
	if err := unix.EpollCtl(rb.epollFD, unix.EPOLL_CTL_ADD, mapFD, &event); err != nil {
		errno := errnoFromError(err)
		return &Error{Op: op, Errno: errno, Log: fmt.Sprintf("user ringbuf: failed to epoll add map fd=%d: %s", mapFD, libbpfErrstr(errno))}
	}
	rb.events = make([]unix.EpollEvent, 1)
	return nil
}

// UserRingBufferFree unmaps the ring and closes the epoll descriptor. The
// map descriptor stays owned by the caller. Samples that were reserved and
// never submitted stay busy in the map, and the kernel's drain stops at the
// first of them. It is nil-safe and idempotent, and does nothing to a
// UserRingBuffer that UserRingBufferNew did not return.
func UserRingBufferFree(rb *UserRingBuffer) {
	if rb == nil || !rb.live {
		return
	}
	rb.release()
	rb.live = false
}

// release unmaps whatever is mapped and closes the epoll descriptor.
func (rb *UserRingBuffer) release() {
	if rb.consumer != nil {
		_ = mmap.Unmap(rb.consumer)
		rb.consumer = nil
	}
	if rb.producer != nil {
		_ = mmap.Unmap(rb.producer)
		rb.producer, rb.data = nil, nil
	}
	if rb.epollFD >= 0 {
		unix.Close(rb.epollFD)
		rb.epollFD = -1
	}
	rb.events = nil
}

// UserRingBufferReserve reserves a record of size bytes at the producer
// position and returns it for the caller to fill. The record is published
// at once with its busy bit set, so the kernel's drain stops at it, and
// consumes no record reserved after it, until UserRingBufferSubmit or
// UserRingBufferDiscard commits it. A size with either of the two top
// bits set, or one whose record with its 8-byte header, rounded up to 8
// bytes, is larger than the whole ring, returns E2BIG; a ring without room
// for the record now returns ENOSPC. A nil or freed buffer returns EINVAL.
// It is not safe for concurrent use.
func UserRingBufferReserve(rb *UserRingBuffer, size uint32) (*UserRingBufferSample, error) {
	const op = "user_ring_buffer__reserve"
	if rb == nil || !rb.live {
		return nil, &Error{Op: op, Errno: unix.EINVAL}
	}

	sample, errno := rb.reserve(size)
	if errno != 0 {
		return nil, &Error{Op: op, Errno: errno}
	}
	return sample, nil
}

// reserve writes the busy header of a size-byte record at the producer
// position, publishes the new producer position and returns the record.
func (rb *UserRingBuffer) reserve(size uint32) (*UserRingBufferSample, unix.Errno) {
	// The top two bits of a header's length are the busy and discard flags.
	if size&(ringbufBusyBit|ringbufDiscardBit) != 0 {
		return nil, unix.E2BIG
	}

	// The consumer position pairs with the kernel's release store when a
	// drain finishes a record, the producer position with this producer's
	// release store below.
	consPos := sys.LoadAcquire64(rb.consumer)
	prodPos := sys.LoadAcquire64(rb.producer)

	maxSize := uint32(rb.mask + 1)
	availSize := maxSize - uint32(prodPos-consPos)
	totalSize := (size + ringbufHeaderSize + 7) / 8 * 8
	if totalSize > maxSize {
		return nil, unix.E2BIG
	}
	if availSize < totalSize {
		return nil, unix.ENOSPC
	}

	header := rb.data[prodPos&rb.mask:]
	binary.NativeEndian.PutUint32(header, size|ringbufBusyBit)
	binary.NativeEndian.PutUint32(header[4:], 0)
	// The kernel reads the header with acquire semantics once it sees the
	// new producer position.
	sys.StoreRelease64(rb.producer, prodPos+uint64(totalSize))

	offset := (prodPos + ringbufHeaderSize) & rb.mask
	end := offset + uint64(size)
	return &UserRingBufferSample{Data: rb.data[offset:end:end], rb: rb, offset: offset}, 0
}

// UserRingBufferReserveBlocking reserves a record as UserRingBufferReserve
// does and, while the ring has no room for it, waits for the kernel to
// report free space, for up to timeoutMS milliseconds; 0 does not wait. The
// kernel reports EPOLLOUT whenever the ring is not completely full, and
// wakes a waiter after each drain that consumed a record unless the program
// passed BPF_RB_NO_WAKEUP, and after every drain with BPF_RB_FORCE_WAKEUP.
// So while the free space is too small for the record but not zero, the
// reservation is retried without sleeping until the time is up. After the
// time is up it tries once more and returns that result, so ENOSPC means
// the ring was still too full. A timeoutMS of -1 waits for one wakeup, with
// no time limit, then tries once more: it does not wait until the record
// fits. A timeout past 32 bits keeps its low 32 bits, as in RingBufferPoll
// and PerfBufferPoll, the value a C caller's conversion to libbpf's int
// timeout_ms gives: 1<<32 does not wait and 1<<32 - 1 is -1. Any other
// negative timeout returns EINVAL; a size that cannot fit returns E2BIG
// without waiting, an interrupted wait EINTR, and a nil or freed buffer
// EINVAL. It is not safe for concurrent use.
func UserRingBufferReserveBlocking(rb *UserRingBuffer, size uint32, timeoutMS int) (*UserRingBufferSample, error) {
	const op = "user_ring_buffer__reserve_blocking"
	if rb == nil || !rb.live {
		return nil, &Error{Op: op, Errno: unix.EINVAL}
	}

	sample, errno := rb.reserveBlocking(size, timeoutMS)
	if errno != 0 {
		return nil, &Error{Op: op, Errno: errno}
	}
	return sample, nil
}

// reserveBlocking retries reserve after each epoll wakeup while it returns
// ENOSPC and time remains.
func (rb *UserRingBuffer) reserveBlocking(size uint32, timeoutMS int) (*UserRingBufferSample, unix.Errno) {
	timeoutMS = epollTimeout(timeoutMS)
	if timeoutMS < 0 && timeoutMS != -1 {
		return nil, unix.EINVAL
	}

	// The monotonic clock, read through the vDSO as clock_gettime is.
	start := time.Now()

	msRemaining := timeoutMS
	for {
		sample, errno := rb.reserve(size)
		if errno != unix.ENOSPC {
			return sample, errno
		}

		if _, err := unix.EpollWait(rb.epollFD, rb.events, msRemaining); err != nil {
			return nil, errnoFromError(err)
		}

		// With no time limit the remaining time stays -1, which ends the
		// loop after this one wait.
		if timeoutMS != -1 {
			msRemaining = timeoutMS - int(time.Since(start)/time.Millisecond)
		}
		if msRemaining <= 0 {
			break
		}
	}

	// Try once more after the time is up.
	return rb.reserve(size)
}

// UserRingBufferSubmit publishes a reserved sample to the kernel: it clears
// the busy bit of the sample's header in one atomic exchange with release
// semantics, so the BPF program's drain sees the bytes written through
// Data. A nil buffer or sample, a freed buffer, a sample of another buffer
// and a sample already submitted or discarded return EINVAL and leave the
// ring alone.
func UserRingBufferSubmit(rb *UserRingBuffer, sample *UserRingBufferSample) error {
	return userRingBufferCommit("user_ring_buffer__submit", rb, sample, false)
}

// UserRingBufferDiscard gives a reserved sample back: it sets the discard
// bit and clears the busy bit of its header in one atomic exchange, and the
// kernel's drain skips the record without calling the program's callback.
// It returns EINVAL in the cases UserRingBufferSubmit does.
func UserRingBufferDiscard(rb *UserRingBuffer, sample *UserRingBufferSample) error {
	return userRingBufferCommit("user_ring_buffer__discard", rb, sample, true)
}

// userRingBufferCommit checks that sample is an uncommitted record of rb,
// commits it and clears its Data.
func userRingBufferCommit(op string, rb *UserRingBuffer, sample *UserRingBufferSample, discard bool) error {
	if rb == nil || !rb.live || sample == nil || sample.rb != rb || sample.done {
		return &Error{Op: op, Errno: unix.EINVAL}
	}

	rb.commit(sample.offset, discard)
	sample.done = true
	sample.Data = nil
	return nil
}

// commit rewrites the header of the record whose data starts at offset:
// busy bit cleared, discard bit set for a discarded record. The header is 8
// bytes before the data, modulo the ring size, since a record whose header
// ends the ring starts its data at offset 0.
func (rb *UserRingBuffer) commit(offset uint64, discard bool) {
	hdrOffset := rb.mask + 1 + offset - ringbufHeaderSize
	header := rb.data[hdrOffset&rb.mask:]

	newLen := binary.NativeEndian.Uint32(header) &^ ringbufBusyBit
	if discard {
		newLen |= ringbufDiscardBit
	}
	// Pairs with the kernel's acquire load of the header when it drains.
	sys.ExchangeAcqRel32(header, newLen)
}
