// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf_internal.h
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: pr_warn

// Package pr carries the warnings of the internal packages to the print
// function of the libbpf package, which owns it, as every C file of libbpf
// shares pr_warn. The internal packages cannot import the libbpf package,
// which imports them.
package pr

import "sync/atomic"

// warnFn holds the function Warn calls, nil until SetWarn is called.
var warnFn atomic.Pointer[func(format string, args ...any)]

// SetWarn makes fn the function Warn calls. The libbpf package sets its
// warning printer when it is initialized. It is safe for concurrent use.
func SetWarn(fn func(format string, args ...any)) {
	warnFn.Store(&fn)
}

// Warn prints a warning where the caller carries on: format and args are
// formatted as fmt.Sprintf formats them, without the "libbpf: " prefix,
// which the function SetWarn set adds. Before SetWarn it does nothing.
func Warn(format string, args ...any) {
	if fn := warnFn.Load(); fn != nil {
		(*fn)(format, args...)
	}
}
