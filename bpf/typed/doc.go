// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

// Package typed reads and writes BPF maps with Go types instead of byte
// slices.
//
// The bpf package passes keys, values and records as []byte, as the C API
// does. This package adds a codec that turns a Go type into those bytes and
// back, and typed views over a map: Map for the maps with one value per key
// and PerCPUMap for the per-CPU maps. Every call still goes straight to the
// map; nothing is cached. Use the bpf package directly for the raw bytes,
// for a call this package does not wrap, or for a hot path that decodes
// only part of a value.
//
// # Layout
//
// The codec is packed and positional. A struct's fields are encoded in
// declaration order, each at the offset where the previous one ended, with
// no implicit padding, so a Go struct matches a C struct when its fields
// have the same sizes in the same order. Where the C compiler pads, add the
// padding as a blank field, which encodes as zeros and is skipped on
// decode:
//
//	// struct flow { __u32 saddr; __u16 sport; /* 2 bytes of padding */ __u64 bytes; };
//	type Flow struct {
//		SAddr net.IP `bpf:"type=ip4"`
//		SPort uint16 `bpf:"endian=be"`
//		_     [2]byte
//		Bytes uint64 `bpf:"volatile"`
//	}
//
// The size of every type is fixed. NewMap and NewPerCPUMap check it against
// the map's key and value sizes before any access and return a
// *LayoutError when they differ. That check does not see a wrong field
// order or a missing pad that keeps the total size; Codec.Fields lists the
// offsets the codec uses, to compare with the C struct.
//
// # Field types
//
// Without a tag the codec takes the sized integers (int8 to int64, uint8 to
// uint64, and named types over them such as time.Duration), bool as one
// byte, arrays of any supported type, and structs of supported fields.
// Integers use the native byte order. These need a tag:
//
//   - net.IP: type=ip4, 4 bytes, or type=ip6, 16 bytes, in network order.
//     An IPv4 address encodes into a type=ip6 field in its IPv4-mapped form.
//     A nil IP encodes as zeros; a decode always gives 4 or 16 bytes.
//   - net.HardwareAddr: type=mac, 6 bytes, or 8 with size=8. A shorter
//     address is zero-padded; a decode gives size bytes.
//   - string: type=string,size=N for a char[N]. At most N-1 bytes are
//     written, so a longer string is cut, and the rest is zero; a decode
//     stops at the first NUL.
//   - []byte: type=bytes,size=N. A shorter slice is zero-padded and a
//     longer one refused; a decode gives all N bytes.
//   - time.Time: type=time, int64 nanoseconds since the Unix epoch. The
//     zero Time encodes as 0 and 0 decodes as the zero Time. BPF's
//     bpf_ktime_get_ns counts from boot, not from the epoch; keep such a
//     timestamp in a uint64 or a time.Duration.
//   - time.Duration: type=duration is optional, int64 nanoseconds.
//
// Pointers, maps, interfaces, other slices, strings without a size,
// platform-sized int, uint and uintptr, floats, and unexported fields other
// than blank padding are refused with a *TypeError that names the field.
// A union, a bitfield or any other custom form implements BPFCodec, which
// the codec calls in place of its own.
//
// # The bpf tag
//
// The bpf struct tag takes comma-separated options:
//
//   - name=<cname>: the C member name, for Codec.Fields and the error
//     messages; the default is the Go name in lower case without
//     underscores. The encoding stays positional.
//   - type=ip4, ip6, mac, string, bytes, time or duration, as above.
//   - size=N: the field size for type=string, bytes and mac.
//   - endian=be or endian=le: the byte order of an integer, an array of
//     integers, a time or a duration.
//   - volatile: the field changes after the element is created, such as a
//     counter or a last-seen time, while the other fields are fixed.
//
// # Volatile fields
//
// Codec.MergeVolatile copies the volatile fields of one value into another,
// and Codec.DecodeVolatile decodes only those fields from raw bytes;
// Map.LookupVolatileInto reads an element and does the latter, refreshing
// the changing part of a value the caller already holds. Only top-level
// fields count: a nested struct field tagged volatile is copied whole, and
// volatile tags inside a nested struct are not read.
//
// # Errors and ownership
//
// The map calls return the error of the map unchanged: the core
// *libbpf.Error, whose errno errors.Is matches, or bpf.ErrClosed. The
// package's own errors are *LayoutError, *TypeError and the sentinels
// ErrMapType, ErrPerCPU, ErrNotPerCPU, ErrPossibleCPUs and ErrMapChanged.
//
// A Map or PerCPUMap is a view: the bpf.Map and its Object own the kernel
// map, the view owns nothing and needs no Close, and it stops working when
// the Object is closed. A Codec is immutable and safe for concurrent use; a
// view is as safe for concurrent use as the map under it.
package typed
