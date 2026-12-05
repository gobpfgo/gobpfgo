// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package typed

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gobpfgo/gobpfgo/bpf/cache"
	"golang.org/x/sys/unix"
)

// defaultCachedEntries is the cache size when neither the options nor the
// map give one.
const defaultCachedEntries = 1024

// CachedOpts sets the size and refresh interval of a Cached.
type CachedOpts struct {
	// MaxEntries is the number of keys the cache holds. Zero uses the
	// map's MaxEntries when it is positive, else 1024. A negative value
	// fails NewCached.
	MaxEntries int
	// TTL is how long a snapshot is served before Get or GetAsync reads
	// the map again, counted from the last read attempt. Zero turns the
	// automatic refresh off. A negative value fails NewCached.
	TTL time.Duration
}

// Cached is a read-through cache in front of a typed Map.
//
// Get returns a *cache.Snapshot of a key's value: the cached one when it is
// fresh, and otherwise one read from the map. Cached is a best-effort
// cache, not a mirror of the map:
//
//   - The map and the cache evict independently. A BPF program, the
//     kernel's LRU or another process can change or delete a key without
//     the cache knowing, and the cache evicts its least recently used key
//     without touching the map. With TTL zero a cached value is served
//     until Update, Delete, Refresh, Purge or eviction removes it.
//   - A refresh that fails keeps the last value: Value and LoadedAt stay,
//     AttemptedAt is the attempt's time, Stale is true and Err is the
//     error. ENOENT there means the map no longer has the key; the caller
//     decides whether to serve the stale value, Delete the key, or log it.
//     The next attempt waits another TTL.
//   - A cold miss reads the map before it inserts, and two goroutines that
//     miss the same key at once may both read it; the last one's snapshot
//     stays. A failed cold read inserts nothing.
//
// Get, GetAsync and Refresh share a gate per key, so at most one refresh
// of a key runs at a time; callers that lose the gate get the current
// snapshot without waiting. No lock is held across a map call. A Snapshot
// is shared by every caller that receives it and must not be modified.
//
// Lookup and LookupInto bypass the cache. Update and Delete write the map
// first and then drop the key from the cache, so the next Get reads the map
// again.
//
// Cached is safe for concurrent use: every method may run from any
// goroutine. Its map calls are element operations, which may run concurrently
// with each other while the Object is loaded, as bpf.Map describes. GetAsync
// makes them from a goroutine of its own, which may still be running after
// the call returned; Wait joins those goroutines, so stop calling GetAsync
// and call Wait before closing the Object.
type Cached[K comparable, V any] struct {
	m   *Map[K, V]
	lru *cache.Cache[K, *cache.Entry[V]]
	ttl time.Duration
	now func() time.Time

	// mu orders the insert of a cold read against the drops of Update,
	// Delete and Purge, which count themselves in gen: a read that began
	// before a drop must not insert the value it read.
	mu  sync.Mutex
	gen atomic.Uint64

	// background counts GetAsync's refreshes, which Wait joins.
	background sync.WaitGroup
}

// NewCached returns an empty cache in front of m. opts may be nil for the
// defaults: the map's MaxEntries, or 1024, and no automatic refresh.
func NewCached[K comparable, V any](m *Map[K, V], opts *CachedOpts) (*Cached[K, V], error) {
	if m == nil {
		return nil, errors.New("typed: nil map")
	}
	var o CachedOpts
	if opts != nil {
		o = *opts
	}
	if o.MaxEntries < 0 {
		return nil, fmt.Errorf("typed: cache max entries %d", o.MaxEntries)
	}
	if o.TTL < 0 {
		return nil, fmt.Errorf("typed: cache TTL %v", o.TTL)
	}
	if o.MaxEntries == 0 {
		o.MaxEntries = defaultCachedEntries
		if n := m.MaxEntries(); n > 0 {
			o.MaxEntries = int(n)
		}
	}
	lru, err := cache.New[K, *cache.Entry[V]](o.MaxEntries)
	if err != nil {
		return nil, err
	}
	return &Cached[K, V]{m: m, lru: lru, ttl: o.TTL, now: time.Now}, nil
}

// Lookup reads k from the map, bypassing the cache, as Map.Lookup does.
func (c *Cached[K, V]) Lookup(k K) (V, error) {
	return c.m.Lookup(k)
}

// LookupInto reads k from the map into *v, bypassing the cache, as
// Map.LookupInto does.
func (c *Cached[K, V]) LookupInto(k K, v *V) error {
	return c.m.LookupInto(k, v)
}

// Get returns the snapshot of k. A cached snapshot is returned as it is
// unless TTL is set and has passed since its AttemptedAt; then the caller
// that wins the key's gate reads the map, publishes the new snapshot and
// returns it, and other callers return the current one. A failed refresh
// returns the stale snapshot with the error; later callers get the same
// snapshot, with Stale and Err set, and no error. A cold miss reads the map
// and returns its error, with a nil snapshot, when the read fails.
func (c *Cached[K, V]) Get(k K) (*cache.Snapshot[V], error) {
	e, ok := c.lru.Get(k)
	if !ok {
		return c.load(k)
	}
	s := e.Load()
	if !c.due(s) || !e.TryRefresh() {
		return s, nil
	}
	return c.refresh(k, e, s)
}

// GetAsync is Get without waiting for a refresh: the caller that wins a
// due key's gate starts the read in a new goroutine, which publishes the
// result later, and every caller returns the current snapshot at once. A
// cold miss still reads the map synchronously, since there is no snapshot
// to return. A panic in a codec during the background read is published as
// a stale snapshot with the panic in Err, so it cannot take the process
// down.
func (c *Cached[K, V]) GetAsync(k K) (*cache.Snapshot[V], error) {
	e, ok := c.lru.Get(k)
	if !ok {
		return c.load(k)
	}
	s := e.Load()
	if c.due(s) && e.TryRefresh() {
		c.background.Go(func() { c.refreshAsync(k, e, s) })
	}
	return s, nil
}

// Wait blocks until every refresh GetAsync started has finished. A refresh
// reads the map from a goroutine of its own, which may outlive the call that
// started it, so Wait is the join point before the map's Object is closed:
// stop calling GetAsync, call Wait, and only then close the Object. A
// GetAsync that runs during Wait is not waited for. The cache stays usable
// afterwards.
func (c *Cached[K, V]) Wait() {
	c.background.Wait()
}

// Refresh reads k from the map now, whatever the TTL, and publishes and
// returns the result as Get does. A cold miss loads as Get does. When
// another refresh of k is in progress, Refresh returns the current
// snapshot without waiting for it.
func (c *Cached[K, V]) Refresh(k K) (*cache.Snapshot[V], error) {
	e, ok := c.lru.Get(k)
	if !ok {
		return c.load(k)
	}
	s := e.Load()
	if !e.TryRefresh() {
		return s, nil
	}
	return c.refresh(k, e, s)
}

// Update writes v for k to the map and, when the write succeeds, drops k
// from the cache, so the next Get reads the value back from the map. Its
// errors are Map.Update's.
func (c *Cached[K, V]) Update(k K, v V, flags uint64) error {
	if err := c.m.Update(k, v, flags); err != nil {
		return err
	}
	c.drop(k)
	return nil
}

// Delete removes k from the map and then from the cache. A key the map
// does not have, ENOENT, is dropped from the cache too, since the map's
// answer is the same; any other error leaves the cache as it was. Its
// errors are Map.Delete's.
func (c *Cached[K, V]) Delete(k K, flags uint64) error {
	err := c.m.Delete(k, flags)
	if err == nil || errors.Is(err, unix.ENOENT) {
		c.drop(k)
	}
	return err
}

// Keys returns the map's keys, as Map.Keys does; the cache is not read.
func (c *Cached[K, V]) Keys() ([]K, error) {
	return c.m.Keys()
}

// CachedKeys returns the keys the cache holds, most recently used first.
// They need not be in the map any more, and the map may hold more.
func (c *Cached[K, V]) CachedKeys() []K {
	return c.lru.Keys()
}

// Purge empties the cache. The map is not touched.
func (c *Cached[K, V]) Purge() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen.Add(1)
	c.lru.Purge()
}

// load reads k from the map and caches the result, unless an Update,
// Delete or Purge ran during the read.
func (c *Cached[K, V]) load(k K) (*cache.Snapshot[V], error) {
	gen := c.gen.Load()
	now := c.now()
	v, err := c.m.Lookup(k)
	if err != nil {
		return nil, err
	}
	s := &cache.Snapshot[V]{Value: v, LoadedAt: now, AttemptedAt: now}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gen.Load() == gen {
		c.lru.Add(k, cache.NewEntry(s))
	}
	return s, nil
}

// refresh reads k from the map for e, whose gate the caller holds, and
// publishes the result: the new value, or old's value marked stale with
// the error. A panic in the read reaches the caller and opens the gate.
func (c *Cached[K, V]) refresh(k K, e *cache.Entry[V], old *cache.Snapshot[V]) (*cache.Snapshot[V], error) {
	defer func() {
		if r := recover(); r != nil {
			e.EndRefresh()
			panic(r)
		}
	}()
	return c.readRefresh(k, e, old)
}

// refreshAsync is refresh for GetAsync's goroutine. A panic in the read is
// published as a stale snapshot with the panic in Err, so a background
// refresh cannot take the process down; the gate is opened by Publish.
func (c *Cached[K, V]) refreshAsync(k K, e *cache.Entry[V], old *cache.Snapshot[V]) {
	defer func() {
		if r := recover(); r != nil {
			now := c.now()
			e.Publish(&cache.Snapshot[V]{
				Value:       old.Value,
				LoadedAt:    old.LoadedAt,
				AttemptedAt: now,
				Stale:       true,
				Err:         fmt.Errorf("typed: refresh panic: %v", r),
			})
		}
	}()
	_, _ = c.readRefresh(k, e, old)
}

// readRefresh reads k and publishes the new or stale snapshot. It does not
// recover: refresh opens the gate and re-panics, refreshAsync publishes the
// panic as a stale snapshot.
func (c *Cached[K, V]) readRefresh(k K, e *cache.Entry[V], old *cache.Snapshot[V]) (*cache.Snapshot[V], error) {
	now := c.now()
	v, err := c.m.Lookup(k)
	if err != nil {
		s := &cache.Snapshot[V]{Value: old.Value, LoadedAt: old.LoadedAt, AttemptedAt: now, Stale: true, Err: err}
		e.Publish(s)
		return s, err
	}
	s := &cache.Snapshot[V]{Value: v, LoadedAt: now, AttemptedAt: now}
	e.Publish(s)
	return s, nil
}

// due reports whether s is old enough for an automatic refresh.
func (c *Cached[K, V]) due(s *cache.Snapshot[V]) bool {
	return c.ttl > 0 && c.now().Sub(s.AttemptedAt) >= c.ttl
}

// drop removes k from the cache and makes cold reads in flight skip their
// insert.
func (c *Cached[K, V]) drop(k K) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen.Add(1)
	c.lru.Delete(k)
}
