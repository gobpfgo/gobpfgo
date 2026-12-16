// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"slices"
	"sync"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// printedMsg is one message a print function received.
type printedMsg struct {
	Level LibbpfPrintLevel
	Msg   string
}

// capturePrints runs fn with a print function that records every message
// and restores the previous one after. Tests that call it must not run in
// parallel, because the print function is process-wide.
func capturePrints(t *testing.T, fn func()) []printedMsg {
	t.Helper()

	var mu sync.Mutex
	var msgs []printedMsg
	prev := LibbpfSetPrint(func(level LibbpfPrintLevel, msg string) {
		mu.Lock()
		defer mu.Unlock()
		msgs = append(msgs, printedMsg{level, msg})
	})
	//lint:ignore SA9010 the restore is the point of the call; its return
	// is the handler it replaced, which the caller does not want.
	defer LibbpfSetPrint(prev)
	fn()

	mu.Lock()
	defer mu.Unlock()
	return msgs
}

// TestLibbpfSetPrint checks the replacement: each call returns the function
// it replaces, a nil function silences the library, and passing the
// previous function back restores it.
func TestLibbpfSetPrint(t *testing.T) {
	var first, second []string
	firstFn := func(_ LibbpfPrintLevel, msg string) { first = append(first, msg) }
	secondFn := func(_ LibbpfPrintLevel, msg string) { second = append(second, msg) }

	orig := LibbpfSetPrint(firstFn)
	//lint:ignore SA9010 the restore is the point of the call; its return is
	// the handler it replaced, which the caller does not want.
	defer LibbpfSetPrint(orig)
	if orig == nil {
		t.Fatal("the default print function is nil")
	}
	prWarn("one %d\n", 1)

	if prev := LibbpfSetPrint(secondFn); prev == nil {
		t.Fatal("LibbpfSetPrint did not return the first function")
	}
	prWarn("two\n")

	if prev := LibbpfSetPrint(nil); prev == nil {
		t.Fatal("LibbpfSetPrint did not return the second function")
	}
	prWarn("dropped\n")

	if prev := LibbpfSetPrint(firstFn); prev != nil {
		t.Fatal("LibbpfSetPrint after nil returned a function")
	}
	prWarn("three\n")

	if want := []string{"libbpf: one 1\n", "libbpf: three\n"}; !slices.Equal(first, want) {
		t.Errorf("first function got %q, want %q", first, want)
	}
	if want := []string{"libbpf: two\n"}; !slices.Equal(second, want) {
		t.Errorf("second function got %q, want %q", second, want)
	}
}

// TestLibbpfPrintLevel checks that a message reaches the print function at
// its level.
func TestLibbpfPrintLevel(t *testing.T) {
	msgs := capturePrints(t, func() {
		prWarn("warn %s\n", "text")
		libbpfPrint(LIBBPF_INFO, "info\n")
		libbpfPrint(LIBBPF_DEBUG, "debug\n")
	})
	want := []printedMsg{{LIBBPF_WARN, "libbpf: warn text\n"}, {LIBBPF_INFO, "info\n"}, {LIBBPF_DEBUG, "debug\n"}}
	if !slices.Equal(msgs, want) {
		t.Errorf("got %v, want %v", msgs, want)
	}
}

// TestParseLogLevel checks the LIBBPF_LOG_LEVEL values, compared without
// case as strcasecmp does.
func TestParseLogLevel(t *testing.T) {
	cases := []struct {
		value string
		level LibbpfPrintLevel
		known bool
	}{
		{"warn", LIBBPF_WARN, true},
		{"WARN", LIBBPF_WARN, true},
		{"Debug", LIBBPF_DEBUG, true},
		{"info", LIBBPF_INFO, true},
		{"", LIBBPF_INFO, false},
		{"verbose", LIBBPF_INFO, false},
		{"warning", LIBBPF_INFO, false},
	}
	for _, c := range cases {
		level, known := parseLogLevel(c.value)
		if level != c.level || known != c.known {
			t.Errorf("parseLogLevel(%q) = %d, %v, want %d, %v", c.value, level, known, c.level, c.known)
		}
	}
}

// TestLibbpfErrstr checks libbpf's errno names and the number it prints for
// an errno it does not name.
func TestLibbpfErrstr(t *testing.T) {
	cases := map[syscall.Errno]string{
		unix.EINVAL:      "-EINVAL",
		unix.EPERM:       "-EPERM",
		unix.ENOTSUP:     "-EOPNOTSUPP",
		unix.EWOULDBLOCK: "-EAGAIN",
		enotsupp:         "-ENOTSUPP",
		unix.EUSERS:      "-87",
		4001:             "-4001",
	}
	for errno, want := range cases {
		if got := libbpfErrstr(errno); got != want {
			t.Errorf("libbpfErrstr(%d) = %q, want %q", errno, got, want)
		}
	}
}
