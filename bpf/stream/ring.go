// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package stream

import (
	"bytes"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/gobpfgo/gobpfgo/bpf"
	"golang.org/x/sys/unix"
)

// RingBufferOpts sets the events channel capacity of a RingBuffer.
type RingBufferOpts struct {
	// Buffer is the number of records the events channel holds. Zero uses
	// 1024. A negative value fails the constructor.
	Buffer int
}

// RingBuffer reads one BPF_MAP_TYPE_RINGBUF map into a channel.
//
// The stream owns a bpf.RingBuffer and a goroutine that polls it. Each
// record is copied before it is sent, so a consumer may keep the slice. When
// the channel is full the stream drops the new record and counts it in
// DroppedByChannel; it never blocks the poller. The kernel keeps no count of
// the records it refused, so a ring program that needs that count increments
// a map or a global when its reservation fails.
//
// The caller must call Close, and must do so before closing the Object that
// owns the map, as with bpf.RingBuffer. Close is idempotent. Events is
// closed when the stream stops; Err is the poll error that stopped it, or
// nil after Close.
type RingBuffer struct {
	reader  poller
	events  chan []byte
	stop    chan struct{}
	done    chan struct{}
	closed  sync.Once
	dropped atomic.Uint64
	errMu   sync.Mutex
	err     error
}

// NewRingBuffer starts a stream over m, which must be a loaded
// BPF_MAP_TYPE_RINGBUF map. The map stays with its Object; the stream owns
// only the reader. It returns bpf.ErrClosed when m's Object is closed and
// the core error otherwise. See bpf.NewRingBuffer.
func NewRingBuffer(m *bpf.Map, opts *RingBufferOpts) (*RingBuffer, error) {
	buffer := defaultBuffer
	if opts != nil {
		if opts.Buffer < 0 {
			return nil, fmt.Errorf("stream: ring buffer channel size %d", opts.Buffer)
		}
		if opts.Buffer > 0 {
			buffer = opts.Buffer
		}
	}
	r := &RingBuffer{
		events: make(chan []byte, buffer),
		stop:   make(chan struct{}),
		done:   make(chan struct{}),
	}
	rb, err := bpf.NewRingBuffer(m, r.push)
	if err != nil {
		return nil, err
	}
	r.reader = rb
	go r.run()
	return r, nil
}

// Events returns the channel the records arrive on. It is closed when the
// stream stops.
func (r *RingBuffer) Events() <-chan []byte {
	if r == nil {
		return nil
	}
	return r.events
}

// DroppedByChannel returns how many records the stream dropped because
// Events was full. It does not count the records the kernel refused, which
// a ring program must count itself.
func (r *RingBuffer) DroppedByChannel() uint64 {
	if r == nil {
		return 0
	}
	return r.dropped.Load()
}

// Err returns the poll error that stopped the stream, or nil. It is safe to
// call after Close.
func (r *RingBuffer) Err() error {
	if r == nil {
		return nil
	}
	r.errMu.Lock()
	defer r.errMu.Unlock()
	return r.err
}

// Close stops the poller, closes Events and releases the reader. It is
// idempotent and safe on a nil *RingBuffer. Buffered records stay readable
// after Close.
func (r *RingBuffer) Close() {
	if r == nil || r.stop == nil {
		return
	}
	r.closed.Do(func() {
		close(r.stop)
		<-r.done
		if r.reader != nil {
			r.reader.Close()
		}
	})
}

// run polls the reader until Close or a poll error.
func (r *RingBuffer) run() {
	defer close(r.done)
	defer close(r.events)
	for {
		select {
		case <-r.stop:
			return
		default:
		}
		_, err := r.reader.Poll(pollTimeoutMS)
		if err == nil || errors.Is(err, unix.EINTR) {
			continue
		}
		r.setErr(err)
		return
	}
}

// push copies one record into the channel, or counts the drop when the
// channel is full. It is the bpf.RingBuffer sample callback.
func (r *RingBuffer) push(data []byte) int {
	select {
	case r.events <- bytes.Clone(data):
	default:
		r.dropped.Add(1)
	}
	return 0
}

func (r *RingBuffer) setErr(err error) {
	r.errMu.Lock()
	r.err = err
	r.errMu.Unlock()
}
