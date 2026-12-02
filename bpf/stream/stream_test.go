// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package stream

import "sync"

// fakePoller is a poller a test scripts. The stream is tested through this
// interface, so the tests need no kernel, map or privileges.
type fakePoller struct {
	mu    sync.Mutex
	poll  func(timeoutMS int) (int, error)
	close int
}

func (f *fakePoller) Poll(timeoutMS int) (int, error) {
	f.mu.Lock()
	poll := f.poll
	f.mu.Unlock()
	return poll(timeoutMS)
}

func (f *fakePoller) Close() {
	f.mu.Lock()
	f.close++
	f.mu.Unlock()
}

func (f *fakePoller) closeCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.close
}

// newTestRing starts a RingBuffer over reader with an events channel of
// buffer records.
func newTestRing(reader poller, buffer int) *RingBuffer {
	r := &RingBuffer{
		reader: reader,
		events: make(chan []byte, buffer),
		stop:   make(chan struct{}),
		done:   make(chan struct{}),
	}
	go r.run()
	return r
}

// newTestPerf starts a PerfBuffer over reader with an events channel of
// buffer records.
func newTestPerf(reader poller, buffer int) *PerfBuffer {
	p := &PerfBuffer{
		reader: reader,
		events: make(chan PerfEvent, buffer),
		stop:   make(chan struct{}),
		done:   make(chan struct{}),
	}
	go p.run()
	return p
}
