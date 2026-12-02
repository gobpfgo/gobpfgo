// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package stream

// poller is the part of bpf.RingBuffer and bpf.PerfBuffer the streams use:
// one poll of the reader and the release of its mappings. The interface
// keeps the stream tests independent of a kernel.
type poller interface {
	Poll(timeoutMS int) (int, error)
	Close()
}

const (
	// defaultBuffer is the events channel capacity when the options leave
	// it zero.
	defaultBuffer = 1024
	// defaultPerfPageCnt is the pages per CPU ring when the options leave
	// the page count zero.
	defaultPerfPageCnt = 8
	// pollTimeoutMS is how long one Poll waits before the goroutine checks
	// for Close. It bounds how long Close waits for a blocked poll.
	pollTimeoutMS = 100
)
