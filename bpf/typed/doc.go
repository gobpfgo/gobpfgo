// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

// Package typed reads and writes BPF maps with Go types instead of byte
// slices.
//
// The bpf package passes keys, values and records as []byte, as the C API
// does. This package adds a codec that turns a Go type into those bytes and
// back, typed views over a map, Map for the maps with one value per key and
// PerCPUMap for the per-CPU maps, and typed ring and perf buffer streams.
// Every map call still goes straight to the map; the map views cache
// nothing. Cached, below, is the opt-in state cache; the bpf package
// remains the raw bytes, the call this package does not wrap, and the hot
// path that decodes only part of a value.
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
// # Typed buffers
//
// RingBuffer and PerfBuffer read a ring buffer or a perf event array as a
// channel of decoded records. Each wraps one bpf/stream stream, which
// polls the map from its own goroutine and copies each record into a
// bounded raw channel, and adds one decode goroutine that turns each record
// into a T with a DecodeFunc, Decoder[T] by default, and sends it on
// Events. A record that fails to decode is dropped and counted in
// DecodeErrors. The decoder waits for the consumer, so a slow consumer
// fills the raw channel and the raw stream drops the newest records,
// counted in DroppedByChannel at the source; PerfBuffer.Lost is the
// kernel's own count. Close stops the decoder, closes Events and closes the
// raw stream, and must run before the Object closes.
//
// The raw bpf/stream channels remain the choice for a custom loop, for
// decoding only part of a record, or for skipping the second goroutine;
// the bpf readers' callbacks see each record in place, without a copy.
//
// # The state cache
//
// Cached puts a bpf/cache LRU in front of a Map for state that is read
// far more often than it changes, such as per-process or per-connection
// metadata. Get returns an immutable *cache.Snapshot with the value, when
// it was read and attempted, and whether the last refresh failed. With a
// TTL, the first caller after the TTL refreshes the key, synchronously in
// Get and in the background in GetAsync, while the others keep the
// current snapshot; a failed refresh keeps the last value and marks it
// stale, and ENOENT there means the map no longer has the key. Update and
// Delete write the map and drop the key from the cache. The cache is
// best-effort, not a mirror: the map and the cache evict independently, so
// a hit can be stale. Map.Lookup is the fresh read; Cached.Lookup is the
// same call.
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
// the Object is closed. A RingBuffer or PerfBuffer owns its streams and
// goroutines and is released by Close. A Cached owns only its LRU and needs
// no Close; a GetAsync refresh may still run after its last use, so Wait
// joins it before the Object closes. A Codec is immutable and safe for
// concurrent use; the element operations of a view may run concurrently
// while the Object is loaded, as bpf.Map describes; and a buffer's methods
// are safe from any goroutine.
package typed
