// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package typed

import (
	"sync"
	"sync/atomic"

	"github.com/gobpfgo/gobpfgo/bpf"
	"github.com/gobpfgo/gobpfgo/bpf/stream"
)

// DecodeFunc turns one record into a T. The record is a copy the stream
// made for this call, so the function may keep it or slices of it. An
// error drops the record and counts it in DecodeErrors.
type DecodeFunc[T any] func([]byte) (T, error)

// RingBufferOpts sets the channel capacity of a RingBuffer; it is the
// bpf/stream type.
type RingBufferOpts = stream.RingBufferOpts

// PerfBufferOpts sets the channel capacity and the per-CPU ring size of a
// PerfBuffer; it is the bpf/stream type.
type PerfBufferOpts = stream.PerfBufferOpts

// Decoder returns a DecodeFunc that decodes the first Size bytes of each
// record with the Codec of T. A record shorter than T is refused with a
// *LayoutError; bytes past Size, such as the padding the kernel adds to a
// perf record, are ignored. It returns the *TypeError of NewCodec when T
// has no encoding.
func Decoder[T any]() (DecodeFunc[T], error) {
	c, err := NewCodec[T]()
	if err != nil {
		return nil, err
	}
	return func(record []byte) (T, error) {
		var v T
		if len(record) < c.Size() {
			return v, &LayoutError{Role: "record", Type: c.typ, Expected: c.Size(), Actual: len(record)}
		}
		if err := c.Unmarshal(record[:c.Size()], &v); err != nil {
			var zero T
			return zero, err
		}
		return v, nil
	}, nil
}

// eventSource is the part of a bpf/stream stream the typed buffers read:
// its channel, its counter and error, and its Close. The interface keeps the
// typed buffers' tests independent of a kernel.
type eventSource[E any] interface {
	Events() <-chan E
	DroppedByChannel() uint64
	Err() error
	Close()
}

// decoder moves records from a raw stream's channel to a typed channel
// through one goroutine, converting each on the way.
type decoder[E, T any] struct {
	src          eventSource[E]
	convert      func(E) (T, error)
	events       chan T
	stop         chan struct{}
	done         chan struct{}
	closed       sync.Once
	decodeErrors atomic.Uint64
}

// startDecoder starts the goroutine over src. The typed channel has the
// raw channel's capacity.
func startDecoder[E, T any](src eventSource[E], convert func(E) (T, error)) *decoder[E, T] {
	d := &decoder[E, T]{
		src:     src,
		convert: convert,
		events:  make(chan T, cap(src.Events())),
		stop:    make(chan struct{}),
		done:    make(chan struct{}),
	}
	go d.run()
	return d
}

// run converts records until close or the end of the raw channel, and then
// closes the typed channel. The send waits on the consumer, so a slow
// consumer fills the raw channel and the raw stream drops; the send also
// watches stop, so close never waits on the consumer.
func (d *decoder[E, T]) run() {
	defer close(d.done)
	defer close(d.events)
	in := d.src.Events()
	for {
		var record E
		var ok bool
		select {
		case <-d.stop:
			return
		case record, ok = <-in:
			if !ok {
				return
			}
		}
		v, err := d.convert(record)
		if err != nil {
			d.decodeErrors.Add(1)
			continue
		}
		select {
		case d.events <- v:
		case <-d.stop:
			return
		}
	}
}

// close stops the goroutine, which closes the typed channel, and then
// closes the raw stream. It is idempotent.
func (d *decoder[E, T]) close() {
	d.closed.Do(func() {
		close(d.stop)
		<-d.done
		d.src.Close()
	})
}

// RingBuffer reads one BPF_MAP_TYPE_RINGBUF map as a channel of T.
//
// It owns a bpf/stream.RingBuffer, whose goroutine copies each record into
// a raw channel, and one more goroutine that decodes each record and sends
// it on Events. A record that fails to decode is dropped and counted in
// DecodeErrors; the stream goes on. The decoder waits for the consumer, so
// a slow consumer fills the raw channel and the raw stream drops the new
// records, counted in DroppedByChannel, as it does without this layer. The
// typed channel has the raw channel's capacity, opts.Buffer or 1024.
//
// The caller must call Close before closing the Object that owns the map.
// Use bpf/stream directly for a custom loop or to decode a record without
// the extra goroutine, and the bpf reader for zero-copy access to the ring.
type RingBuffer[T any] struct {
	d *decoder[[]byte, T]
}

// NewRingBuffer starts a typed stream over m, which must be a loaded
// BPF_MAP_TYPE_RINGBUF map. decode turns each record into a T; nil uses
// Decoder[T]. The map stays with its Object. It returns the *TypeError of
// Decoder for a nil decode and a T without encoding, before any stream
// starts, and otherwise the error of stream.NewRingBuffer.
func NewRingBuffer[T any](m *bpf.Map, decode DecodeFunc[T], opts *RingBufferOpts) (*RingBuffer[T], error) {
	decode, err := orDecoder(decode)
	if err != nil {
		return nil, err
	}
	raw, err := stream.NewRingBuffer(m, opts)
	if err != nil {
		return nil, err
	}
	return newRingBuffer[T](raw, decode), nil
}

// newRingBuffer starts the decoder over a raw ring stream.
func newRingBuffer[T any](src eventSource[[]byte], decode DecodeFunc[T]) *RingBuffer[T] {
	return &RingBuffer[T]{d: startDecoder[[]byte, T](src, decode)}
}

// Events returns the channel the decoded records arrive on. It is closed
// when the stream stops, by Close or by a poll error.
func (r *RingBuffer[T]) Events() <-chan T {
	if r == nil || r.d == nil {
		return nil
	}
	return r.d.events
}

// DecodeErrors returns how many records failed to decode and were dropped.
func (r *RingBuffer[T]) DecodeErrors() uint64 {
	if r == nil || r.d == nil {
		return 0
	}
	return r.d.decodeErrors.Load()
}

// DroppedByChannel returns how many records the raw stream dropped because
// its channel was full. See stream.RingBuffer.DroppedByChannel.
func (r *RingBuffer[T]) DroppedByChannel() uint64 {
	if r == nil || r.d == nil {
		return 0
	}
	return r.d.src.DroppedByChannel()
}

// Err returns the poll error that stopped the raw stream, or nil. It is safe
// to call after Close.
func (r *RingBuffer[T]) Err() error {
	if r == nil || r.d == nil {
		return nil
	}
	return r.d.src.Err()
}

// Close stops the decoder, closes Events and closes the raw stream, which
// releases the reader. It is idempotent and safe on a nil *RingBuffer.
// Decoded records already in Events stay readable after Close; raw records
// not yet decoded are discarded.
func (r *RingBuffer[T]) Close() {
	if r == nil || r.d == nil {
		return
	}
	r.d.close()
}

// PerfEvent is one decoded perf buffer record and the CPU that wrote it.
type PerfEvent[T any] struct {
	CPU  int
	Data T
}

// perfSource is a raw perf stream: an eventSource with the kernel's lost
// count.
type perfSource interface {
	eventSource[stream.PerfEvent]
	Lost() uint64
}

// PerfBuffer reads one BPF_MAP_TYPE_PERF_EVENT_ARRAY map as a channel of
// PerfEvent[T].
//
// It works as RingBuffer does, over a bpf/stream.PerfBuffer, and adds Lost,
// the records the kernel reported lost. A perf record is padded to a
// multiple of 8 bytes, so decode receives up to 7 bytes past the data the
// program wrote; Decoder ignores them.
//
// The caller must call Close before closing the Object that owns the map,
// because the reader removes its perf events from the map.
type PerfBuffer[T any] struct {
	d   *decoder[stream.PerfEvent, PerfEvent[T]]
	src perfSource
}

// NewPerfBuffer starts a typed stream over m, which must be a loaded
// BPF_MAP_TYPE_PERF_EVENT_ARRAY map. decode turns each record into a T; nil
// uses Decoder[T]. It returns the errors NewRingBuffer does, with those of
// stream.NewPerfBuffer.
func NewPerfBuffer[T any](m *bpf.Map, decode DecodeFunc[T], opts *PerfBufferOpts) (*PerfBuffer[T], error) {
	decode, err := orDecoder(decode)
	if err != nil {
		return nil, err
	}
	raw, err := stream.NewPerfBuffer(m, opts)
	if err != nil {
		return nil, err
	}
	return newPerfBuffer[T](raw, decode), nil
}

// newPerfBuffer starts the decoder over a raw perf stream.
func newPerfBuffer[T any](src perfSource, decode DecodeFunc[T]) *PerfBuffer[T] {
	convert := func(e stream.PerfEvent) (PerfEvent[T], error) {
		v, err := decode(e.Data)
		return PerfEvent[T]{CPU: e.CPU, Data: v}, err
	}
	return &PerfBuffer[T]{d: startDecoder(src, convert), src: src}
}

// Events returns the channel the decoded records arrive on. It is closed
// when the stream stops, by Close or by a poll error.
func (p *PerfBuffer[T]) Events() <-chan PerfEvent[T] {
	if p == nil || p.d == nil {
		return nil
	}
	return p.d.events
}

// DecodeErrors returns how many records failed to decode and were dropped.
func (p *PerfBuffer[T]) DecodeErrors() uint64 {
	if p == nil || p.d == nil {
		return 0
	}
	return p.d.decodeErrors.Load()
}

// DroppedByChannel returns how many records the raw stream dropped because
// its channel was full. See stream.PerfBuffer.DroppedByChannel.
func (p *PerfBuffer[T]) DroppedByChannel() uint64 {
	if p == nil || p.d == nil {
		return 0
	}
	return p.src.DroppedByChannel()
}

// Lost returns the records the kernel reported lost. See
// stream.PerfBuffer.Lost.
func (p *PerfBuffer[T]) Lost() uint64 {
	if p == nil || p.d == nil {
		return 0
	}
	return p.src.Lost()
}

// Err returns the poll error that stopped the raw stream, or nil. It is safe
// to call after Close.
func (p *PerfBuffer[T]) Err() error {
	if p == nil || p.d == nil {
		return nil
	}
	return p.src.Err()
}

// Close stops the decoder, closes Events and closes the raw stream, which
// releases the reader and removes its perf events from the map. It is
// idempotent and safe on a nil *PerfBuffer.
func (p *PerfBuffer[T]) Close() {
	if p == nil || p.d == nil {
		return
	}
	p.d.close()
}

// orDecoder returns decode, or Decoder[T] when decode is nil.
func orDecoder[T any](decode DecodeFunc[T]) (DecodeFunc[T], error) {
	if decode != nil {
		return decode, nil
	}
	return Decoder[T]()
}
