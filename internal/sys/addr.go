// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package sys

import "reflect"

// addr returns the address of the first byte in b without importing unsafe,
// or 0 for an empty b. It hands reflect a pointer to that byte, which an
// interface holds as is, rather than the slice, whose header the conversion
// to an interface would copy to the heap on every call. Value.Pointer makes
// its operand escape, so the compiler keeps b's bytes on the heap, where the
// garbage collector does not move them. The caller must keep b alive until
// the syscall returns.
func addr(b []byte) uintptr {
	if len(b) == 0 {
		return 0
	}
	return reflect.ValueOf(&b[0]).Pointer()
}
