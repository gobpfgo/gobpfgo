// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package cache

import (
	"sync/atomic"
	"time"
)

// Snapshot is one published state of an Entry. Once published it is shared
// by every reader and must not be modified; a writer publishes a new
// Snapshot instead.
type Snapshot[V any] struct {
	// Value is the last value read successfully. A failed refresh keeps
	// the previous Value.
	Value V
	// LoadedAt is when Value was read.
	LoadedAt time.Time
	// AttemptedAt is when the last read, successful or not, started. A
	// refresh schedule counts from it, so a failing source is retried
	// once per interval rather than on every read.
	AttemptedAt time.Time
	// Stale reports that the last refresh failed and Value is older than
	// AttemptedAt.
	Stale bool
	// Err is the error of the last refresh, nil after a successful one.
	Err error
}

// Entry is a read-copy-update cell holding the current *Snapshot of one key.
//
// Readers call Load, which never blocks. A writer first wins TryRefresh,
// which admits one writer at a time, reads the new state without holding
// any lock, and then calls Publish with a new Snapshot, or EndRefresh when
// it has nothing to publish. The zero Entry holds no Snapshot and is ready
// to use; NewEntry returns one that holds its first Snapshot.
type Entry[V any] struct {
	snap       atomic.Pointer[Snapshot[V]]
	refreshing atomic.Bool
}

// NewEntry returns an Entry holding s and no refresh in progress.
func NewEntry[V any](s *Snapshot[V]) *Entry[V] {
	e := &Entry[V]{}
	e.snap.Store(s)
	return e
}

// Load returns the current Snapshot, nil for an Entry that holds none. It
// never blocks, even while a refresh is in progress.
func (e *Entry[V]) Load() *Snapshot[V] {
	return e.snap.Load()
}

// TryRefresh claims the refresh gate. It returns true for the one caller
// that moved the gate from open to claimed, which must then call Publish
// or EndRefresh, and false while another caller holds it.
func (e *Entry[V]) TryRefresh() bool {
	return e.refreshing.CompareAndSwap(false, true)
}

// Publish stores s as the current Snapshot and opens the refresh gate.
// Readers that load after Publish see s; a nil s keeps the current Snapshot
// and only opens the gate.
func (e *Entry[V]) Publish(s *Snapshot[V]) {
	if s != nil {
		e.snap.Store(s)
	}
	e.refreshing.Store(false)
}

// EndRefresh opens the refresh gate without publishing, for a writer that
// has nothing to publish. It is idempotent and never touches the snapshot,
// so calling it after Publish changes nothing for readers. Publish already
// opened the gate, though, and another writer may hold it by then, which
// EndRefresh would open under it: call it on the path that does not
// publish, not deferred after one that does.
func (e *Entry[V]) EndRefresh() {
	e.refreshing.Store(false)
}
