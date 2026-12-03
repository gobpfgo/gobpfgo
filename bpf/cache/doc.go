// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

// Package cache holds the two building blocks of a state cache: a generic
// LRU, Cache, and a copy-on-write cell, Entry, that publishes immutable
// Snapshot values.
//
// The package knows nothing about BPF. It imports neither bpf nor libbpf, so
// it can cache any state that is expensive to read. The bpf/typed package
// composes it with a typed map in typed.Cached; a program that wants another
// policy composes the two types itself.
//
// # A read-through cache, not a mirror
//
// A cache built from these types is a read-through, best-effort cache of a
// BPF map, not a mirror of it. The map and the Go LRU evict independently:
// the kernel drops an LRU hash element or a BPF program deletes a key
// without telling the cache, and the cache evicts its least recently used
// key without touching the map. A hit can therefore be stale, and a key the
// cache holds may be gone from the map.
//
// When a refresh reads the map and gets ENOENT, the source of truth no
// longer has the entry. The cache does not decide what that means: the
// caller keeps the last-known value and chooses whether to serve it stale,
// delete it, or log it. typed.Cached publishes such a refresh as a Snapshot
// with Stale set and Err holding the error.
//
// Cache does not know about the BPF map, does not call back into a loader,
// and has no TTL. It stores what the caller adds and evicts by recency
// alone. Loading, refresh timing and invalidation belong to the caller.
//
// # Concurrency
//
// Cache is safe for concurrent use. It has one mutex, held only for the list
// and map operations of one call; it is never held across a BPF map call or
// any other call into the caller's code, so a slow map read never blocks the
// cache.
//
// Entry is the read-copy-update cell. Load is one atomic pointer load and
// never blocks. A writer that wins TryRefresh, an atomic compare-and-swap,
// reads the new state outside any lock, builds a new Snapshot and stores it
// with Publish, which also clears the gate; readers see the old Snapshot or
// the new one, never a mix. A writer that ends without publishing calls
// EndRefresh instead. A Snapshot is shared by every reader once published
// and must not be modified.
package cache
