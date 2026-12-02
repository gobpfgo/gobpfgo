// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package stream

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/gobpfgo/gobpfgo/libbpf"
	"golang.org/x/sys/unix"
)

func TestPerfBufferPushAndCounters(t *testing.T) {
	p := &PerfBuffer{events: make(chan PerfEvent, 1)}
	data := []byte{1, 2, 3}
	p.push(3, data)
	data[0] = 9
	select {
	case got := <-p.events:
		if got.CPU != 3 || !bytes.Equal(got.Data, []byte{1, 2, 3}) {
			t.Fatalf("event = %+v, want CPU 3 data [1 2 3]", got)
		}
	default:
		t.Fatal("no event")
	}
	p.push(0, []byte{4})
	p.push(0, []byte{5})
	if got := p.DroppedByChannel(); got != 1 {
		t.Fatalf("DroppedByChannel = %d, want 1", got)
	}
	p.addLost(0, 3)
	p.addLost(1, 4)
	if got := p.Lost(); got != 7 {
		t.Fatalf("Lost = %d, want 7", got)
	}
}

func TestPerfBufferRunStopsOnError(t *testing.T) {
	fake := &fakePoller{poll: func(int) (int, error) { return 0, unix.EIO }}
	p := newTestPerf(fake, 1)
	select {
	case <-p.done:
	case <-time.After(time.Second):
		t.Fatal("stream did not stop")
	}
	if !errors.Is(p.Err(), unix.EIO) {
		t.Fatalf("Err = %v, want EIO", p.Err())
	}
	if _, ok := <-p.events; ok {
		t.Fatal("events channel is open")
	}
	p.Close()
	if got := fake.closeCount(); got != 1 {
		t.Fatalf("reader closes = %d, want 1", got)
	}
}

func TestPerfBufferCloseIsIdempotent(t *testing.T) {
	fake := &fakePoller{poll: func(int) (int, error) {
		time.Sleep(time.Millisecond)
		return 0, nil
	}}
	p := newTestPerf(fake, 1)
	p.Close()
	p.Close()
	if got := fake.closeCount(); got != 1 {
		t.Fatalf("reader closes = %d, want 1", got)
	}
	if _, ok := <-p.events; ok {
		t.Fatal("events channel is open")
	}
}

func TestPerfBufferNegativeOptions(t *testing.T) {
	if _, err := NewPerfBuffer(nil, &PerfBufferOpts{Buffer: -1}); err == nil {
		t.Fatal("NewPerfBuffer with a negative buffer succeeded")
	}
	if _, err := NewPerfBuffer(nil, &PerfBufferOpts{PageCnt: -1}); err == nil {
		t.Fatal("NewPerfBuffer with a negative page count succeeded")
	}
}

func TestPerfBufferNilMap(t *testing.T) {
	p, err := NewPerfBuffer(nil, nil)
	if p != nil {
		t.Fatal("NewPerfBuffer with a nil map returned a stream")
	}
	var coreErr *libbpf.Error
	if !errors.As(err, &coreErr) || coreErr.Op != "perf_buffer__new" || coreErr.Errno != unix.EINVAL {
		t.Fatalf("NewPerfBuffer with a nil map = %v, want perf_buffer__new EINVAL", err)
	}
}
