// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

// Package libbpf parses BPF ELF objects and manages their maps and programs
// in pure Go.
//
// The manual is at https://gobpfgo.com.
//
// An object is opened from a file or a memory buffer and inspected without
// touching the kernel: the ELF sections, the BTF types, the BTF-defined maps
// and the program sections are parsed into Go values. The load step will use
// the same object model to create maps and programs and keep their descriptors
// in the object.
//
// Errors are *Error values that preserve the kernel errno. An object is not
// safe for concurrent use: its own calls run one at a time, and only the
// element operations of a loaded map, BpfMapLookupElem and the four calls
// next to it, may run concurrently with each other.
//
// The header of every source file records the libbpf source, commit and
// symbols it was translated from, or gobpfgo-origin for original code. The
// godocs describe the Go API, its ownership and its limits.
package libbpf
