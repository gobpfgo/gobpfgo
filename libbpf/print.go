// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf.c
// libbpf-source: src/libbpf_internal.h
// libbpf-source: src/libbpf_utils.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: libbpf_set_print, libbpf_print_fn_t, libbpf_print_level, libbpf_print, __base_pr, pr_warn, pr_info, libbpf_errstr

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/gobpfgo/gobpfgo/internal/pr"
	"golang.org/x/sys/unix"
)

// LibbpfPrintLevel is the level of a library message.
type LibbpfPrintLevel int

// The message levels, from the most to the least important.
const (
	LIBBPF_WARN LibbpfPrintLevel = iota
	LIBBPF_INFO
	LIBBPF_DEBUG
)

// LibbpfPrintFn receives one library message at its level. The message is
// formatted, starts with "libbpf: " and ends with a newline. It is called on
// the goroutine whose library call prints, which may be any goroutine.
type LibbpfPrintFn func(level LibbpfPrintLevel, msg string)

// printFn holds the process-wide print function, nil when printing is off.
var printFn atomic.Pointer[LibbpfPrintFn]

func init() {
	fn := LibbpfPrintFn(basePrint)
	printFn.Store(&fn)
	// The internal packages print their warnings through prWarn.
	pr.SetWarn(prWarn)
}

// LibbpfSetPrint makes fn the print function of every library message in the
// process and returns the one it replaces, which can be passed back later to
// restore it. A nil fn turns printing off. Until the first call, messages go
// to standard error, at LIBBPF_INFO and more important levels unless the
// LIBBPF_LOG_LEVEL environment variable, read at the first message, says
// warn, info or debug. It is safe for concurrent use.
//
// The library prints where it warns and carries on. Where an operation
// fails, the message is in the returned error's Log instead.
func LibbpfSetPrint(fn LibbpfPrintFn) LibbpfPrintFn {
	var next *LibbpfPrintFn
	if fn != nil {
		next = &fn
	}
	prev := printFn.Swap(next)
	if prev == nil {
		return nil
	}
	return *prev
}

// libbpfPrint formats a message and hands it to the print function, if any.
func libbpfPrint(level LibbpfPrintLevel, format string, args ...any) {
	fn := printFn.Load()
	if fn == nil {
		return
	}
	(*fn)(level, fmt.Sprintf(format, args...))
}

// prWarn prints a warning with the library's "libbpf: " prefix.
func prWarn(format string, args ...any) {
	libbpfPrint(LIBBPF_WARN, "libbpf: "+format, args...)
}

// prInfo prints an informational message with the library's "libbpf: "
// prefix.
func prInfo(format string, args ...any) {
	libbpfPrint(LIBBPF_INFO, "libbpf: "+format, args...)
}

// logLevelEnv names the environment variable of the default print
// function's level.
const logLevelEnv = "LIBBPF_LOG_LEVEL"

// baseMinLevel is the least important level the default print function
// shows, from LIBBPF_LOG_LEVEL, which it reads once. An unrecognized value
// is reported on standard error and leaves the default, LIBBPF_INFO.
var baseMinLevel = sync.OnceValue(func() LibbpfPrintLevel {
	verbosity, ok := os.LookupEnv(logLevelEnv)
	if !ok {
		return LIBBPF_INFO
	}
	level, known := parseLogLevel(verbosity)
	if !known {
		fmt.Fprintf(os.Stderr, "libbpf: unrecognized '%s' envvar value: '%s', should be one of 'warn', 'debug', or 'info'.\n", logLevelEnv, verbosity)
		return LIBBPF_INFO
	}
	return level
})

// parseLogLevel returns the level a LIBBPF_LOG_LEVEL value names, compared
// without case, and whether it names one.
func parseLogLevel(verbosity string) (LibbpfPrintLevel, bool) {
	switch {
	case strings.EqualFold(verbosity, "warn"):
		return LIBBPF_WARN, true
	case strings.EqualFold(verbosity, "debug"):
		return LIBBPF_DEBUG, true
	case strings.EqualFold(verbosity, "info"):
		return LIBBPF_INFO, true
	}
	return LIBBPF_INFO, false
}

// basePrint is the default print function: messages up to baseMinLevel go
// to standard error.
func basePrint(level LibbpfPrintLevel, msg string) {
	if level > baseMinLevel() {
		return
	}
	fmt.Fprint(os.Stderr, msg)
}

// libbpfErrstr formats errno as libbpf's messages do: the negated name of
// an errno libbpf knows, such as -ENOMEM, and the negated number otherwise.
func libbpfErrstr(errno unix.Errno) string {
	return pr.Errstr(errno)
}
