// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package typed

import (
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gobpfgo/gobpfgo/bpf/stream"
	"golang.org/x/sys/unix"
)

// fakeSource is a raw stream a test feeds by hand: send puts a record on
// its channel, stopWith ends it as a poll error does, and Close ends it as
// Close does. It counts its Close calls.
type fakeSource[E any] struct {
	events  chan E
	dropped atomic.Uint64
	lost    atomic.Uint64
	closes  atomic.Int32
	end     sync.Once
	errMu   sync.Mutex
	err     error
}

func newFakeSource[E any](capacity int) *fakeSource[E] {
	return &fakeSource[E]{events: make(chan E, capacity)}
}

func (f *fakeSource[E]) Events() <-chan E         { return f.events }
func (f *fakeSource[E]) DroppedByChannel() uint64 { return f.dropped.Load() }
func (f *fakeSource[E]) Lost() uint64             { return f.lost.Load() }

func (f *fakeSource[E]) Err() error {
	f.errMu.Lock()
	defer f.errMu.Unlock()
	return f.err
}

func (f *fakeSource[E]) Close() {
	f.closes.Add(1)
	f.end.Do(func() { close(f.events) })
}

// stopWith ends the stream with err, as a raw stream's failed poll does.
func (f *fakeSource[E]) stopWith(err error) {
	f.errMu.Lock()
	f.err = err
	f.errMu.Unlock()
	f.end.Do(func() { close(f.events) })
}

// receive returns the next event, failing the test after a second.
func receive[T any](t *testing.T, events <-chan T) T {
	t.Helper()
	select {
	case v, ok := <-events:
		if !ok {
			t.Fatal("events channel closed")
		}
		return v
	case <-time.After(time.Second):
		t.Fatal("no event within a second")
	}
	panic("unreachable")
}

// waitClosed fails the test unless events is closed within a second, after
// yielding what is left in it.
func waitClosed[T any](t *testing.T, events <-chan T) []T {
	t.Helper()
	var rest []T
	timeout := time.After(time.Second)
	for {
		select {
		case v, ok := <-events:
			if !ok {
				return rest
			}
			rest = append(rest, v)
		case <-timeout:
			t.Fatal("events channel still open after a second")
		}
	}
}

// u32Decoder decodes a native uint32 record.
func u32Decoder(t *testing.T) DecodeFunc[uint32] {
	t.Helper()
	decode, err := Decoder[uint32]()
	if err != nil {
		t.Fatal(err)
	}
	return decode
}

func TestRingBufferDecodesAndCountsErrors(t *testing.T) {
	src := newFakeSource[[]byte](4)
	r := newRingBuffer(src, u32Decoder(t))
	defer r.Close()
	if cap(r.Events()) != 4 {
		t.Fatalf("Events capacity = %d, want the raw channel's 4", cap(r.Events()))
	}

	src.events <- native(uint32(1))
	src.events <- []byte{1, 2} // too short: dropped and counted
	src.events <- native(uint32(3), uint32(99))
	if got := []uint32{receive(t, r.Events()), receive(t, r.Events())}; !slices.Equal(got, []uint32{1, 3}) {
		t.Fatalf("events = %v, want [1 3]", got)
	}
	if got := r.DecodeErrors(); got != 1 {
		t.Fatalf("DecodeErrors = %d, want 1", got)
	}
	src.dropped.Store(5)
	if got := r.DroppedByChannel(); got != 5 {
		t.Fatalf("DroppedByChannel = %d, want the raw stream's 5", got)
	}
}

func TestRingBufferStopsWithTheRawStream(t *testing.T) {
	src := newFakeSource[[]byte](4)
	r := newRingBuffer(src, u32Decoder(t))
	src.events <- native(uint32(7))
	src.stopWith(unix.EIO)

	// The decoder drains what the raw stream sent, then closes Events.
	if rest := waitClosed(t, r.Events()); !slices.Equal(rest, []uint32{7}) {
		t.Fatalf("events before the close = %v, want [7]", rest)
	}
	if !errors.Is(r.Err(), unix.EIO) {
		t.Fatalf("Err = %v, want EIO", r.Err())
	}
	r.Close()
	if got := src.closes.Load(); got != 1 {
		t.Fatalf("raw Close calls = %d, want 1", got)
	}
}

// TestRingBufferCloseWithBlockedDecoder fills the typed channel with no
// consumer, so the decoder waits on its send and the raw channel fills
// behind it. Close must still return, closing both.
func TestRingBufferCloseWithBlockedDecoder(t *testing.T) {
	src := newFakeSource[[]byte](1)
	r := newRingBuffer(src, u32Decoder(t))
	for i := range 3 {
		select {
		case src.events <- native(uint32(i)):
		case <-time.After(time.Second):
			t.Fatalf("raw record %d not taken", i)
		}
	}
	// One record waits in Events, one in the decoder's send, one in the
	// raw channel: the raw stream is the one that would now drop.
	select {
	case src.events <- native(uint32(9)):
		t.Fatal("the raw channel took a fourth record past a blocked decoder")
	case <-time.After(20 * time.Millisecond):
	}

	closed := make(chan struct{})
	go func() {
		r.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("Close blocked on the decoder")
	}
	if rest := waitClosed(t, r.Events()); !slices.Equal(rest, []uint32{0}) {
		t.Fatalf("events after Close = %v, want the buffered [0]", rest)
	}
	r.Close()
	if got := src.closes.Load(); got != 1 {
		t.Fatalf("raw Close calls = %d, want 1 after two Close", got)
	}
}

func TestRingBufferNil(t *testing.T) {
	for _, r := range []*RingBuffer[uint32]{nil, {}} {
		r.Close()
		if r.Events() != nil || r.DecodeErrors() != 0 || r.DroppedByChannel() != 0 || r.Err() != nil {
			t.Fatalf("%#v returned a non-zero value", r)
		}
	}
	for _, p := range []*PerfBuffer[uint32]{nil, {}} {
		p.Close()
		if p.Events() != nil || p.DecodeErrors() != 0 || p.DroppedByChannel() != 0 || p.Lost() != 0 || p.Err() != nil {
			t.Fatalf("%#v returned a non-zero value", p)
		}
	}
}

func TestPerfBufferDecodesWithCPU(t *testing.T) {
	src := newFakeSource[stream.PerfEvent](4)
	p := newPerfBuffer(src, u32Decoder(t))

	// A perf record carries up to 7 bytes of padding past the data.
	src.events <- stream.PerfEvent{CPU: 3, Data: append(native(uint32(42)), 0, 0, 0, 0)}
	src.events <- stream.PerfEvent{CPU: 1, Data: nil}
	if got := receive(t, p.Events()); got != (PerfEvent[uint32]{CPU: 3, Data: 42}) {
		t.Fatalf("event = %+v, want CPU 3, 42", got)
	}
	src.lost.Store(11)
	src.dropped.Store(2)
	src.stopWith(unix.EBADF)
	waitClosed(t, p.Events())
	if p.DecodeErrors() != 1 || p.Lost() != 11 || p.DroppedByChannel() != 2 || !errors.Is(p.Err(), unix.EBADF) {
		t.Fatalf("DecodeErrors %d, Lost %d, DroppedByChannel %d, Err %v; want 1, 11, 2, EBADF",
			p.DecodeErrors(), p.Lost(), p.DroppedByChannel(), p.Err())
	}
	p.Close()
	p.Close()
	if got := src.closes.Load(); got != 1 {
		t.Fatalf("raw Close calls = %d, want 1", got)
	}
}

func TestCustomDecodeFunc(t *testing.T) {
	src := newFakeSource[[]byte](2)
	r := newRingBuffer(src, func(record []byte) (string, error) {
		if len(record) == 0 {
			return "", errors.New("empty")
		}
		return string(record), nil
	})
	defer r.Close()
	src.events <- nil
	src.events <- []byte("open")
	if got := receive(t, r.Events()); got != "open" {
		t.Fatalf("event = %q, want open", got)
	}
	if r.DecodeErrors() != 1 {
		t.Fatalf("DecodeErrors = %d, want 1", r.DecodeErrors())
	}
}

func TestDecoderRecordSize(t *testing.T) {
	decode := u32Decoder(t)
	_, err := decode([]byte{1, 2, 3})
	var layout *LayoutError
	if !errors.As(err, &layout) || layout.Role != "record" || layout.Expected != 4 || layout.Actual != 3 {
		t.Fatalf("decode of 3 bytes = %v, want a record *LayoutError", err)
	}
	if _, err := Decoder[int](); !errors.As(err, new(*TypeError)) {
		t.Fatalf("Decoder[int] = %v, want a *TypeError", err)
	}
}

func TestNewBuffersRefuseBeforeStarting(t *testing.T) {
	// A T without encoding fails before any stream starts, so a nil map
	// is never reached.
	if r, err := NewRingBuffer[int](nil, nil, nil); r != nil || !errors.As(err, new(*TypeError)) {
		t.Fatalf("NewRingBuffer[int] = %v, %v; want a *TypeError", r, err)
	}
	if p, err := NewPerfBuffer[int](nil, nil, nil); p != nil || !errors.As(err, new(*TypeError)) {
		t.Fatalf("NewPerfBuffer[int] = %v, %v; want a *TypeError", p, err)
	}
	// The raw stream's own errors come back unchanged.
	if _, err := NewRingBuffer[uint32](nil, nil, &RingBufferOpts{Buffer: -1}); err == nil {
		t.Fatal("NewRingBuffer with a negative buffer succeeded")
	}
	if _, err := NewPerfBuffer[uint32](nil, nil, &PerfBufferOpts{PageCnt: -1}); err == nil {
		t.Fatal("NewPerfBuffer with a negative page count succeeded")
	}
	if _, err := NewRingBuffer[uint32](nil, nil, nil); err == nil {
		t.Fatal("NewRingBuffer over a nil map succeeded")
	}
}
