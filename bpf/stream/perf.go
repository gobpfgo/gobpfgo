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

// PerfBufferOpts sets the events channel capacity and the per-CPU ring size
// of a PerfBuffer.
type PerfBufferOpts struct {
	// Buffer is the number of events the channel holds. Zero uses 1024.
	// A negative value fails the constructor.
	Buffer int
	// PageCnt is the size of each CPU's data ring in pages, a positive
	// power of two. Zero uses 8. A negative value fails the constructor.
	PageCnt int
}

// PerfEvent is one perf buffer record and the CPU that wrote it.
type PerfEvent struct {
	CPU  int
	Data []byte
}

// PerfBuffer reads one BPF_MAP_TYPE_PERF_EVENT_ARRAY map into a channel.
//
// The stream owns a bpf.PerfBuffer and a goroutine that polls it. Each
// record is copied before it is sent, so a consumer may keep the slice. When
// the channel is full the stream drops the new record and counts it in
// DroppedByChannel; it never blocks the poller. Lost counts the records the
// kernel reports lost, as the perf buffer does.
//
// The caller must call Close, and must do so before closing the Object that
// owns the map, because the reader removes its perf events from the map
// through the map's descriptor. Close is idempotent. Events is closed when
// the stream stops; Err is the poll error that stopped it, or nil after
// Close.
type PerfBuffer struct {
	reader  poller
	events  chan PerfEvent
	stop    chan struct{}
	done    chan struct{}
	closed  sync.Once
	dropped atomic.Uint64
	lost    atomic.Uint64
	errMu   sync.Mutex
	err     error
}

// NewPerfBuffer starts a stream over m, which must be a loaded
// BPF_MAP_TYPE_PERF_EVENT_ARRAY map. The map stays with its Object; the
// stream owns only the reader. It returns bpf.ErrClosed when m's Object is
// closed and the core error otherwise. See bpf.NewPerfBuffer.
func NewPerfBuffer(m *bpf.Map, opts *PerfBufferOpts) (*PerfBuffer, error) {
	buffer, pageCnt := defaultBuffer, defaultPerfPageCnt
	if opts != nil {
		if opts.Buffer < 0 {
			return nil, fmt.Errorf("stream: perf buffer channel size %d", opts.Buffer)
		}
		if opts.Buffer > 0 {
			buffer = opts.Buffer
		}
		if opts.PageCnt < 0 {
			return nil, fmt.Errorf("stream: perf buffer page count %d", opts.PageCnt)
		}
		if opts.PageCnt > 0 {
			pageCnt = opts.PageCnt
		}
	}
	p := &PerfBuffer{
		events: make(chan PerfEvent, buffer),
		stop:   make(chan struct{}),
		done:   make(chan struct{}),
	}
	pb, err := bpf.NewPerfBuffer(m, pageCnt, p.push, p.addLost, nil)
	if err != nil {
		return nil, err
	}
	p.reader = pb
	go p.run()
	return p, nil
}

// Events returns the channel the records arrive on. It is closed when the
// stream stops.
func (p *PerfBuffer) Events() <-chan PerfEvent {
	if p == nil {
		return nil
	}
	return p.events
}

// Lost returns the records the kernel reported lost. It is the count the
// perf buffer's lost callback receives, not the records the stream dropped.
func (p *PerfBuffer) Lost() uint64 {
	if p == nil {
		return 0
	}
	return p.lost.Load()
}

// DroppedByChannel returns how many records the stream dropped because
// Events was full.
func (p *PerfBuffer) DroppedByChannel() uint64 {
	if p == nil {
		return 0
	}
	return p.dropped.Load()
}

// Err returns the poll error that stopped the stream, or nil. It is safe to
// call after Close.
func (p *PerfBuffer) Err() error {
	if p == nil {
		return nil
	}
	p.errMu.Lock()
	defer p.errMu.Unlock()
	return p.err
}

// Close stops the poller, closes Events and releases the reader. It is
// idempotent and safe on a nil *PerfBuffer. Buffered events stay readable
// after Close.
func (p *PerfBuffer) Close() {
	if p == nil || p.stop == nil {
		return
	}
	p.closed.Do(func() {
		close(p.stop)
		<-p.done
		if p.reader != nil {
			p.reader.Close()
		}
	})
}

func (p *PerfBuffer) run() {
	defer close(p.done)
	defer close(p.events)
	for {
		select {
		case <-p.stop:
			return
		default:
		}
		_, err := p.reader.Poll(pollTimeoutMS)
		if err == nil || errors.Is(err, unix.EINTR) {
			continue
		}
		p.setErr(err)
		return
	}
}

func (p *PerfBuffer) push(cpu int, data []byte) {
	select {
	case p.events <- PerfEvent{CPU: cpu, Data: bytes.Clone(data)}:
	default:
		p.dropped.Add(1)
	}
}

func (p *PerfBuffer) addLost(_ int, count uint64) {
	p.lost.Add(count)
}

func (p *PerfBuffer) setErr(err error) {
	p.errMu.Lock()
	p.err = err
	p.errMu.Unlock()
}
