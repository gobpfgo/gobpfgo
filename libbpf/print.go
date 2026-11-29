// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf.c
// libbpf-source: src/libbpf_internal.h
// libbpf-source: src/libbpf_utils.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: libbpf_set_print, libbpf_print_fn_t, libbpf_print_level, libbpf_print, __base_pr, pr_warn, libbpf_errstr

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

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

// libbpfErrnoNames are the errnos libbpf_errstr names.
var libbpfErrnoNames = map[unix.Errno]string{
	unix.E2BIG:           "E2BIG",
	unix.EACCES:          "EACCES",
	unix.EADDRINUSE:      "EADDRINUSE",
	unix.EADDRNOTAVAIL:   "EADDRNOTAVAIL",
	unix.EAGAIN:          "EAGAIN",
	unix.EALREADY:        "EALREADY",
	unix.EBADF:           "EBADF",
	unix.EBADFD:          "EBADFD",
	unix.EBUSY:           "EBUSY",
	unix.ECANCELED:       "ECANCELED",
	unix.ECHILD:          "ECHILD",
	unix.EDEADLK:         "EDEADLK",
	unix.EDOM:            "EDOM",
	unix.EEXIST:          "EEXIST",
	unix.EFAULT:          "EFAULT",
	unix.EFBIG:           "EFBIG",
	unix.EILSEQ:          "EILSEQ",
	unix.EINPROGRESS:     "EINPROGRESS",
	unix.EINTR:           "EINTR",
	unix.EINVAL:          "EINVAL",
	unix.EIO:             "EIO",
	unix.EISDIR:          "EISDIR",
	unix.ELOOP:           "ELOOP",
	unix.EMFILE:          "EMFILE",
	unix.EMLINK:          "EMLINK",
	unix.EMSGSIZE:        "EMSGSIZE",
	unix.ENAMETOOLONG:    "ENAMETOOLONG",
	unix.ENFILE:          "ENFILE",
	unix.ENODATA:         "ENODATA",
	unix.ENODEV:          "ENODEV",
	unix.ENOENT:          "ENOENT",
	unix.ENOEXEC:         "ENOEXEC",
	unix.ENOLINK:         "ENOLINK",
	unix.ENOMEM:          "ENOMEM",
	unix.ENOSPC:          "ENOSPC",
	unix.ENOTBLK:         "ENOTBLK",
	unix.ENOTDIR:         "ENOTDIR",
	enotsupp:             "ENOTSUPP",
	unix.ENOTTY:          "ENOTTY",
	unix.ENXIO:           "ENXIO",
	unix.EOPNOTSUPP:      "EOPNOTSUPP",
	unix.EOVERFLOW:       "EOVERFLOW",
	unix.EPERM:           "EPERM",
	unix.EPIPE:           "EPIPE",
	unix.EPROTO:          "EPROTO",
	unix.EPROTONOSUPPORT: "EPROTONOSUPPORT",
	unix.ERANGE:          "ERANGE",
	unix.EROFS:           "EROFS",
	unix.ESPIPE:          "ESPIPE",
	unix.ESRCH:           "ESRCH",
	unix.ETXTBSY:         "ETXTBSY",
	unix.EUCLEAN:         "EUCLEAN",
	unix.EXDEV:           "EXDEV",
}

// libbpfErrstr formats errno as libbpf's messages do: the negated name of
// an errno libbpf knows, such as -ENOMEM, and the negated number otherwise.
func libbpfErrstr(errno unix.Errno) string {
	if name, ok := libbpfErrnoNames[errno]; ok {
		return "-" + name
	}
	return strconv.Itoa(-int(errno))
}
