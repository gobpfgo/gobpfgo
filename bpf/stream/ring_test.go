// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package stream

import (
	"bytes"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gobpfgo/gobpfgo/libbpf"
	"golang.org/x/sys/unix"
)

func TestRingBufferPushCopiesAndDrops(t *testing.T) {
	r := &RingBuffer{events: make(chan []byte, 1)}
	data := []byte{1, 2, 3}
	if got := r.push(data); got != 0 {
		t.Fatalf("push returned %d, want 0", got)
	}
	data[0] = 9
	select {
	case got := <-r.events:
		if !bytes.Equal(got, []byte{1, 2, 3}) {
			t.Fatalf("event = %v, want [1 2 3]", got)
		}
	default:
		t.Fatal("no event")
	}
	r.push([]byte{4})
	r.push([]byte{5})
	if got := r.DroppedByChannel(); got != 1 {
		t.Fatalf("DroppedByChannel = %d, want 1", got)
	}
}

func TestRingBufferRunStopsOnError(t *testing.T) {
	fake := &fakePoller{poll: func(int) (int, error) { return 0, unix.EIO }}
	r := newTestRing(fake, 1)
	select {
	case <-r.done:
	case <-time.After(time.Second):
		t.Fatal("stream did not stop")
	}
	if !errors.Is(r.Err(), unix.EIO) {
		t.Fatalf("Err = %v, want EIO", r.Err())
	}
	if _, ok := <-r.events; ok {
		t.Fatal("events channel is open")
	}
	r.Close()
	if got := fake.closeCount(); got != 1 {
		t.Fatalf("reader closes = %d, want 1", got)
	}
}

func TestRingBufferRunRetriesEINTR(t *testing.T) {
	var calls atomic.Int32
	fake := &fakePoller{poll: func(int) (int, error) {
		if calls.Add(1) < 3 {
			return 0, unix.EINTR
		}
		return 0, unix.EIO
	}}
	r := newTestRing(fake, 1)
	select {
	case <-r.done:
	case <-time.After(time.Second):
		t.Fatal("stream did not stop")
	}
	if got := calls.Load(); got != 3 {
		t.Fatalf("polls = %d, want 3", got)
	}
	if !errors.Is(r.Err(), unix.EIO) {
		t.Fatalf("Err = %v, want EIO", r.Err())
	}
	r.Close()
}

func TestRingBufferCloseIsIdempotent(t *testing.T) {
	fake := &fakePoller{poll: func(int) (int, error) {
		time.Sleep(time.Millisecond)
		return 0, nil
	}}
	r := newTestRing(fake, 1)
	r.Close()
	r.Close()
	if got := fake.closeCount(); got != 1 {
		t.Fatalf("reader closes = %d, want 1", got)
	}
	if _, ok := <-r.events; ok {
		t.Fatal("events channel is open")
	}
}

func TestRingBufferNegativeBuffer(t *testing.T) {
	if _, err := NewRingBuffer(nil, &RingBufferOpts{Buffer: -1}); err == nil {
		t.Fatal("NewRingBuffer with a negative buffer succeeded")
	}
}

func TestRingBufferNilMap(t *testing.T) {
	r, err := NewRingBuffer(nil, nil)
	if r != nil {
		t.Fatal("NewRingBuffer with a nil map returned a stream")
	}
	var coreErr *libbpf.Error
	if !errors.As(err, &coreErr) || coreErr.Op != "ring_buffer__new" || coreErr.Errno != unix.EINVAL {
		t.Fatalf("NewRingBuffer with a nil map = %v, want ring_buffer__new EINVAL", err)
	}
}
