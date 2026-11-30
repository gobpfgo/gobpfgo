// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package bpf

import "github.com/gobpfgo/gobpfgo/libbpf"

// RingBuffer reads records from one or more BPF_MAP_TYPE_RINGBUF maps, each
// with its own callback, through the core libbpf.RingBuffer.
//
// The RingBuffer owns the core reader: its mappings of the rings and its
// epoll descriptor. The Objects keep the map descriptors. Closing an Object
// does not close the reader, whose mappings keep the maps alive, and Close
// does not close a map. The caller must call Close.
//
// The callbacks take no ctx, unlike the core's: a callback closes over the
// state it needs. A nil or zero-value RingBuffer passes nil to the core and
// a closed one its freed reader: the methods with an error result return
// the core EINVAL, and EpollFD returns -1.
type RingBuffer struct {
	rb *libbpf.RingBuffer
}

// ringSample adapts a layer callback to the core's, which takes a ctx the
// layer does not use. A nil callback stays nil, so the core refuses it.
func ringSample(sample func(data []byte) int) libbpf.RingBufferSampleFunc {
	if sample == nil {
		return nil
	}
	return func(_ any, data []byte) int { return sample(data) }
}

// NewRingBuffer creates a reader over m, which must be a loaded
// BPF_MAP_TYPE_RINGBUF map, and calls sample for each of its records. sample
// returns a negative value to stop the consumption with that errno, and its
// data aliases the ring, so it must be copied to be kept, as
// libbpf.RingBufferSampleFunc documents. The core's RingBufferOpts are
// empty, so NewRingBuffer takes none.
//
// It returns ErrClosed when m's Object is closed and the core *libbpf.Error
// otherwise. A nil Map, or one without a descriptor, goes to the core as -1,
// and so does a nil sample as nil: both are the core EINVAL. A map of
// another type is EINVAL too. See libbpf.RingBufferNew.
func NewRingBuffer(m *Map, sample func(data []byte) int) (*RingBuffer, error) {
	if m.isClosed() {
		return nil, ErrClosed
	}
	rb, err := libbpf.RingBufferNew(m.FD(), ringSample(sample), nil, nil)
	if err != nil {
		return nil, err
	}
	return &RingBuffer{rb: rb}, nil
}

// live returns the core reader, or nil for a nil RingBuffer.
func (r *RingBuffer) live() *libbpf.RingBuffer {
	if r == nil {
		return nil
	}
	return r.rb
}

// Add adds the ring buffer map m to the reader, with its own callback
// sample, which follows the rules of NewRingBuffer's. It returns ErrClosed
// when m's Object is closed and the core *libbpf.Error otherwise: EINVAL
// for a nil, zero-value or closed RingBuffer, and for a nil Map or sample
// as NewRingBuffer has them. See libbpf.RingBufferAdd.
func (r *RingBuffer) Add(m *Map, sample func(data []byte) int) error {
	if m.isClosed() {
		return ErrClosed
	}
	return libbpf.RingBufferAdd(r.live(), m.FD(), ringSample(sample), nil)
}

// Poll waits up to timeoutMS milliseconds for records and consumes them; a
// negative timeout blocks. It returns the number of records consumed, and
// the errno a callback returned stops it. See libbpf.RingBufferPoll for the
// timeout's range.
func (r *RingBuffer) Poll(timeoutMS int) (int, error) {
	return libbpf.RingBufferPoll(r.live(), timeoutMS)
}

// Consume consumes every available record without waiting and returns how
// many it consumed. See libbpf.RingBufferConsume.
func (r *RingBuffer) Consume() (int, error) {
	return libbpf.RingBufferConsume(r.live())
}

// ConsumeN consumes at most n records without waiting; a negative n is
// EINVAL. See libbpf.RingBufferConsumeN.
func (r *RingBuffer) ConsumeN(n int) (int, error) {
	return libbpf.RingBufferConsumeN(r.live(), n)
}

// EpollFD returns the reader's epoll descriptor, for a caller's own event
// loop, or -1 for a nil, zero-value or closed RingBuffer. The descriptor
// belongs to the reader.
func (r *RingBuffer) EpollFD() int {
	return libbpf.RingBufferEpollFD(r.live())
}

// Close unmaps the rings and closes the epoll descriptor; the maps stay
// with their Objects. The records' data slices must not be used afterwards.
// Close is idempotent and safe on a nil or zero-value RingBuffer.
func (r *RingBuffer) Close() {
	libbpf.RingBufferFree(r.live())
}

// PerfBuffer reads records from a BPF_MAP_TYPE_PERF_EVENT_ARRAY map, through
// one perf event ring per CPU, with the core libbpf.PerfBuffer.
//
// The PerfBuffer owns the core reader: its perf events, their mappings and
// its epoll descriptor. The Object keeps the map descriptor. Closing the
// Object does not close the reader, and Close does not close the map. Close
// removes the reader's perf events from the map through the descriptor the
// reader was created with, as libbpf does, so close the PerfBuffer before
// its Object, which releases that descriptor. The caller must call Close.
//
// The callbacks take no ctx, unlike the core's: a callback closes over the
// state it needs. A nil or zero-value PerfBuffer passes nil to the core and
// a closed one its freed reader: the methods with an error result return
// the core EINVAL, BufferCnt returns 0 and EpollFD -1.
type PerfBuffer struct {
	pb *libbpf.PerfBuffer
}

// NewPerfBuffer creates a reader over m, which must be a loaded
// BPF_MAP_TYPE_PERF_EVENT_ARRAY map, with one perf event per online CPU.
// pageCnt is the size of each CPU's data ring in pages, a power of two.
// sample is called for each record and lost when the kernel reports
// dropped records; either may be nil. The data sample gets aliases the
// ring, so it must be copied to be kept. opts may be nil.
//
// It returns ErrClosed when m's Object is closed and the core *libbpf.Error
// otherwise. A nil Map, or one without a descriptor, goes to the core as
// -1, the core EINVAL, and so is a pageCnt that is not a positive power of
// two. See libbpf.PerfBufferNew.
func NewPerfBuffer(m *Map, pageCnt int, sample func(cpu int, data []byte), lost func(cpu int, lost uint64), opts *libbpf.PerfBufferOpts) (*PerfBuffer, error) {
	if m.isClosed() {
		return nil, ErrClosed
	}
	var sampleFn libbpf.PerfBufferSampleFunc
	if sample != nil {
		sampleFn = func(_ any, cpu int, data []byte) { sample(cpu, data) }
	}
	var lostFn libbpf.PerfBufferLostFunc
	if lost != nil {
		lostFn = func(_ any, cpu int, count uint64) { lost(cpu, count) }
	}
	pb, err := libbpf.PerfBufferNew(m.FD(), pageCnt, sampleFn, lostFn, nil, opts)
	if err != nil {
		return nil, err
	}
	return &PerfBuffer{pb: pb}, nil
}

// live returns the core reader, or nil for a nil PerfBuffer.
func (b *PerfBuffer) live() *libbpf.PerfBuffer {
	if b == nil {
		return nil
	}
	return b.pb
}

// Poll waits up to timeoutMS milliseconds for records and reads them; a
// negative timeout blocks. It returns the number of CPU buffers that had
// records, like libbpf. See libbpf.PerfBufferPoll for the timeout's range.
func (b *PerfBuffer) Poll(timeoutMS int) (int, error) {
	return libbpf.PerfBufferPoll(b.live(), timeoutMS)
}

// Consume reads every available record of every CPU buffer without
// waiting. See libbpf.PerfBufferConsume.
func (b *PerfBuffer) Consume() error {
	return libbpf.PerfBufferConsume(b.live())
}

// ConsumeBuffer reads every available record of the CPU buffer bufIdx,
// which is below BufferCnt. See libbpf.PerfBufferConsumeBuffer.
func (b *PerfBuffer) ConsumeBuffer(bufIdx int) error {
	return libbpf.PerfBufferConsumeBuffer(b.live(), bufIdx)
}

// BufferCnt returns the number of CPU buffers, or 0 for a nil, zero-value
// or closed PerfBuffer. See libbpf.PerfBufferBufferCnt.
func (b *PerfBuffer) BufferCnt() int {
	return libbpf.PerfBufferBufferCnt(b.live())
}

// BufferFD returns the perf event descriptor of the CPU buffer bufIdx. The
// descriptor belongs to the reader. See libbpf.PerfBufferBufferFD.
func (b *PerfBuffer) BufferFD(bufIdx int) (int, error) {
	return libbpf.PerfBufferBufferFD(b.live(), bufIdx)
}

// Buffer returns the mapping of the CPU buffer bufIdx, the perf metadata
// page followed by the data ring, and the data ring's size. The slice
// belongs to the reader and must not be used after Close. See
// libbpf.PerfBufferBuffer.
func (b *PerfBuffer) Buffer(bufIdx int) ([]byte, int, error) {
	return libbpf.PerfBufferBuffer(b.live(), bufIdx)
}

// EpollFD returns the reader's epoll descriptor, for a caller's own event
// loop, or -1 for a nil, zero-value or closed PerfBuffer. The descriptor
// belongs to the reader.
func (b *PerfBuffer) EpollFD() int {
	return libbpf.PerfBufferEpollFD(b.live())
}

// Close disables and closes the perf events, removes them from the map,
// unmaps their rings and closes the epoll descriptor; the map stays with
// its Object. Close is idempotent and safe on a nil or zero-value
// PerfBuffer.
func (b *PerfBuffer) Close() {
	libbpf.PerfBufferFree(b.live())
}

// UserRingBuffer writes records into a BPF_MAP_TYPE_USER_RINGBUF map, which
// a BPF program drains with bpf_user_ringbuf_drain, through the core
// libbpf.UserRingBuffer.
//
// The UserRingBuffer owns the core producer: its mappings of the ring and
// its epoll descriptor. The Object keeps the map descriptor. Closing the
// Object does not close the producer, whose mappings keep the map alive,
// and Close does not close the map. The caller must call Close.
//
// Reserve and ReserveBlocking are not safe for concurrent use. A nil or
// zero-value UserRingBuffer passes nil to the core and a closed one its
// freed producer: every method but Close returns the core EINVAL.
type UserRingBuffer struct {
	rb *libbpf.UserRingBuffer
}

// NewUserRingBuffer creates a producer for m, which must be a loaded
// BPF_MAP_TYPE_USER_RINGBUF map. The core's UserRingBufferOpts are empty,
// so NewUserRingBuffer takes none.
//
// It returns ErrClosed when m's Object is closed and the core *libbpf.Error
// otherwise. A nil Map, or one without a descriptor, goes to the core as
// -1, which the core, like libbpf, hands to the kernel: the error is the
// kernel's errno for a bad descriptor, EBADF or EBADFD by kernel version,
// not EINVAL. A map of another type is EINVAL. See libbpf.UserRingBufferNew.
func NewUserRingBuffer(m *Map) (*UserRingBuffer, error) {
	if m.isClosed() {
		return nil, ErrClosed
	}
	rb, err := libbpf.UserRingBufferNew(m.FD(), nil)
	if err != nil {
		return nil, err
	}
	return &UserRingBuffer{rb: rb}, nil
}

// live returns the core producer, or nil for a nil UserRingBuffer.
func (u *UserRingBuffer) live() *libbpf.UserRingBuffer {
	if u == nil {
		return nil
	}
	return u.rb
}

// Reserve reserves a record of size bytes and returns it for the caller to
// fill through its Data. The sample is the core libbpf.UserRingBufferSample
// and belongs to this UserRingBuffer: pass the pointer Reserve returned to
// Submit or Discard exactly once, and do not copy the sample. The program's
// drain stops at a reserved record until it is committed. A ring without
// room is ENOSPC and a size that cannot fit is E2BIG. See
// libbpf.UserRingBufferReserve.
func (u *UserRingBuffer) Reserve(size uint32) (*libbpf.UserRingBufferSample, error) {
	return libbpf.UserRingBufferReserve(u.live(), size)
}

// ReserveBlocking reserves a record as Reserve does and, while the ring has
// no room for it, waits up to timeoutMS milliseconds for the program to
// drain it; -1 waits for one wakeup. The sample follows the rules of
// Reserve's. See libbpf.UserRingBufferReserveBlocking for the waits and the
// timeout's range.
func (u *UserRingBuffer) ReserveBlocking(size uint32, timeoutMS int) (*libbpf.UserRingBufferSample, error) {
	return libbpf.UserRingBufferReserveBlocking(u.live(), size, timeoutMS)
}

// Submit publishes sample, which Reserve or ReserveBlocking of this
// UserRingBuffer returned, to the program, and clears its Data. A nil
// sample, one of another buffer and one already committed are EINVAL. See
// libbpf.UserRingBufferSubmit.
func (u *UserRingBuffer) Submit(sample *libbpf.UserRingBufferSample) error {
	return libbpf.UserRingBufferSubmit(u.live(), sample)
}

// Discard gives sample back without delivering it to the program, and
// clears its Data. It returns EINVAL in the cases Submit does. See
// libbpf.UserRingBufferDiscard.
func (u *UserRingBuffer) Discard(sample *libbpf.UserRingBufferSample) error {
	return libbpf.UserRingBufferDiscard(u.live(), sample)
}

// Close unmaps the ring and closes the epoll descriptor; the map stays with
// its Object. A sample reserved and not committed stays busy in the map,
// and its Data must not be used afterwards. Close is idempotent and safe on
// a nil or zero-value UserRingBuffer.
func (u *UserRingBuffer) Close() {
	libbpf.UserRingBufferFree(u.live())
}
