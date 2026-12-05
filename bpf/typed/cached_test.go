// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package typed

import (
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gobpfgo/gobpfgo/bpf/cache"
	"github.com/gobpfgo/gobpfgo/libbpf"
	"golang.org/x/sys/unix"
)

// procStat is the cached value: a count and the last time, 16 bytes.
type procStat struct {
	Count uint64
	Last  uint64
}

// fakeClock is a clock a test moves by hand.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (f *fakeClock) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now
}

func (f *fakeClock) advance(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.now = f.now.Add(d)
}

// cachedFixture is a Cached over a hash fake of uint32 to procStat, with a
// fake clock.
type cachedFixture struct {
	fake  *fakeMap
	m     *Map[uint32, procStat]
	c     *Cached[uint32, procStat]
	clock *fakeClock
}

func newCachedFixture(t *testing.T, opts *CachedOpts) *cachedFixture {
	t.Helper()
	fake := newFakeMap(libbpf.BPF_MAP_TYPE_HASH, 4, 16, 8)
	m, err := NewMap[uint32, procStat](fake)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewCached(m, opts)
	if err != nil {
		t.Fatalf("NewCached: %v", err)
	}
	clock := &fakeClock{now: time.Unix(1000, 0)}
	c.now = clock.Now
	return &cachedFixture{fake: fake, m: m, c: c, clock: clock}
}

// set writes the map behind the cache's back, as a BPF program would.
func (f *cachedFixture) set(t *testing.T, k uint32, count uint64) {
	t.Helper()
	if err := f.m.Update(k, procStat{Count: count, Last: count}, libbpf.BPF_ANY); err != nil {
		t.Fatal(err)
	}
}

// get calls Get and requires a snapshot with the count and no error.
func (f *cachedFixture) get(t *testing.T, k uint32, count uint64) *cache.Snapshot[procStat] {
	t.Helper()
	s, err := f.c.Get(k)
	if err != nil || s == nil || s.Value.Count != count {
		t.Fatalf("Get(%d) = %+v, %v; want count %d", k, s, err, count)
	}
	return s
}

// wantLookups fails the test unless the map has served n lookups.
func (f *cachedFixture) wantLookups(t *testing.T, n int) {
	t.Helper()
	if got := f.fake.lookupCount(); got != n {
		t.Fatalf("map lookups = %d, want %d", got, n)
	}
}

func TestNewCachedOptions(t *testing.T) {
	f := newCachedFixture(t, nil)
	for k := range uint32(9) {
		f.set(t, k%8, 1)
	}
	// The map's MaxEntries, 8, is the default size.
	for k := range uint32(8) {
		f.get(t, k, 1)
	}
	if n := len(f.c.CachedKeys()); n != 8 {
		t.Fatalf("cached %d keys, want 8", n)
	}

	unsized := newFakeMap(libbpf.BPF_MAP_TYPE_HASH, 4, 16, 0)
	m, err := NewMap[uint32, procStat](unsized)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewCached(m, &CachedOpts{})
	if err != nil {
		t.Fatal(err)
	}
	unsized.maxEntries = 2000
	for k := range uint32(1100) {
		unsized.put(native(k), make([]byte, 16))
		if _, err := c.Get(k); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(c.CachedKeys()); n != defaultCachedEntries {
		t.Fatalf("cached %d keys, want the default %d", n, defaultCachedEntries)
	}

	for _, opts := range []*CachedOpts{{MaxEntries: -1}, {TTL: -time.Second}} {
		if _, err := NewCached(f.m, opts); err == nil {
			t.Errorf("NewCached(%+v) succeeded", *opts)
		}
	}
	if _, err := NewCached[uint32, procStat](nil, nil); err == nil {
		t.Error("NewCached(nil) succeeded")
	}
}

func TestCachedColdAndWarm(t *testing.T) {
	f := newCachedFixture(t, nil)
	f.set(t, 1, 10)

	s := f.get(t, 1, 10)
	now := f.clock.Now()
	if !s.LoadedAt.Equal(now) || !s.AttemptedAt.Equal(now) || s.Stale || s.Err != nil {
		t.Fatalf("cold snapshot = %+v, want loaded and attempted now, fresh", *s)
	}
	f.wantLookups(t, 1)

	// The map changes, but without a TTL the warm Get serves the snapshot.
	f.set(t, 1, 11)
	f.clock.advance(time.Hour)
	if again := f.get(t, 1, 10); again != s {
		t.Fatal("warm Get returned another snapshot")
	}
	f.wantLookups(t, 1)
}

func TestCachedColdFailureCachesNothing(t *testing.T) {
	f := newCachedFixture(t, nil)
	s, err := f.c.Get(5)
	if s != nil {
		t.Fatalf("Get of a missing key returned %+v", *s)
	}
	wantErrno(t, "Get of a missing key", err, unix.ENOENT)
	if keys := f.c.CachedKeys(); len(keys) != 0 {
		t.Fatalf("CachedKeys = %v, want none", keys)
	}
	// No negative caching: the next Get reads the map again.
	f.set(t, 5, 1)
	f.get(t, 5, 1)
}

func TestCachedTTL(t *testing.T) {
	f := newCachedFixture(t, &CachedOpts{TTL: time.Second})
	f.set(t, 1, 10)
	first := f.get(t, 1, 10)

	f.set(t, 1, 11)
	f.clock.advance(999 * time.Millisecond)
	if s := f.get(t, 1, 10); s != first {
		t.Fatal("Get before the TTL read the map")
	}
	f.clock.advance(time.Millisecond)
	s := f.get(t, 1, 11)
	if now := f.clock.Now(); !s.LoadedAt.Equal(now) || !s.AttemptedAt.Equal(now) || s.Stale {
		t.Fatalf("refreshed snapshot = %+v, want loaded now", *s)
	}
	f.wantLookups(t, 2)
}

func TestCachedStaleOnENOENT(t *testing.T) {
	f := newCachedFixture(t, &CachedOpts{TTL: time.Second})
	f.set(t, 1, 10)
	first := f.get(t, 1, 10)

	// A BPF program deletes the key; the cache does not know.
	if err := f.m.Delete(1, 0); err != nil {
		t.Fatal(err)
	}
	f.clock.advance(time.Second)
	s, err := f.c.Get(1)
	wantErrno(t, "refresh of a deleted key", err, unix.ENOENT)
	if s.Value.Count != 10 || !s.LoadedAt.Equal(first.LoadedAt) || !s.AttemptedAt.Equal(f.clock.Now()) ||
		!s.Stale || !errors.Is(s.Err, unix.ENOENT) {
		t.Fatalf("stale snapshot = %+v, want the old value, attempted now, Stale and ENOENT", *s)
	}

	// Until another TTL passes, Get serves the stale snapshot quietly.
	f.clock.advance(500 * time.Millisecond)
	if again, err := f.c.Get(1); again != s || err != nil {
		t.Fatalf("Get within the TTL = %+v, %v; want the stale snapshot and no error", again, err)
	}
	f.wantLookups(t, 2)

	// The key comes back; the next attempt clears Stale.
	f.set(t, 1, 12)
	f.clock.advance(500 * time.Millisecond)
	if fresh := f.get(t, 1, 12); fresh.Stale || fresh.Err != nil {
		t.Fatalf("snapshot after recovery = %+v, want fresh", *fresh)
	}
}

func TestCachedGetAsync(t *testing.T) {
	f := newCachedFixture(t, &CachedOpts{TTL: time.Second})
	f.set(t, 1, 10)

	// A cold miss loads before returning.
	first, err := f.c.GetAsync(1)
	if err != nil || first.Value.Count != 10 {
		t.Fatalf("cold GetAsync = %+v, %v", first, err)
	}
	f.set(t, 1, 11)
	f.clock.advance(time.Second)
	s, err := f.c.GetAsync(1)
	if s != first || err != nil {
		t.Fatalf("due GetAsync = %+v, %v; want the current snapshot at once", s, err)
	}
	f.c.Wait()
	f.wantLookups(t, 2)
	if s := f.get(t, 1, 11); !s.AttemptedAt.Equal(f.clock.Now()) {
		t.Fatalf("background refresh published %+v", *s)
	}

	// A failed background refresh publishes the stale snapshot.
	f.setLookupErr(unix.EIO)
	f.clock.advance(time.Second)
	f.c.GetAsync(1)
	f.c.Wait()
	if s, err := f.c.Get(1); err != nil || !s.Stale || !errors.Is(s.Err, unix.EIO) || s.Value.Count != 11 {
		t.Fatalf("after a failed background refresh: %+v, %v", s, err)
	}
}

// TestCachedWaitJoinsAsyncRefresh requires Wait to return only after a
// GetAsync refresh has read the map, which is the join a caller makes before
// closing the Object.
func TestCachedWaitJoinsAsyncRefresh(t *testing.T) {
	f := newCachedFixture(t, &CachedOpts{TTL: time.Second})
	f.set(t, 1, 10)
	if _, err := f.c.Get(1); err != nil {
		t.Fatalf("Get: %v", err)
	}

	release := make(chan struct{})
	reading := make(chan struct{}, 1)
	f.fake.setLookupErr(func([]byte) error {
		reading <- struct{}{}
		<-release
		return nil
	})
	f.clock.advance(time.Second)
	if _, err := f.c.GetAsync(1); err != nil {
		t.Fatalf("GetAsync: %v", err)
	}
	<-reading

	done := make(chan struct{})
	go func() {
		f.c.Wait()
		close(done)
	}()
	select {
	case <-done:
		t.Fatal("Wait returned while a refresh was reading the map")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Wait did not return after the refresh finished")
	}
}

// setLookupErr makes every map lookup fail with errno.
func (f *cachedFixture) setLookupErr(errno unix.Errno) {
	f.fake.setLookupErr(func([]byte) error { return coreError("bpf_map_lookup_elem", errno) })
}

func TestCachedRefresh(t *testing.T) {
	f := newCachedFixture(t, nil)
	f.set(t, 1, 10)
	if s, err := f.c.Refresh(1); err != nil || s.Value.Count != 10 {
		t.Fatalf("cold Refresh = %+v, %v", s, err)
	}
	f.set(t, 1, 11)
	if s, err := f.c.Refresh(1); err != nil || s.Value.Count != 11 {
		t.Fatalf("Refresh without a TTL = %+v, %v; want 11", s, err)
	}
	f.get(t, 1, 11)

	f.setLookupErr(unix.EPERM)
	s, err := f.c.Refresh(1)
	wantErrno(t, "failed Refresh", err, unix.EPERM)
	if !s.Stale || s.Value.Count != 11 {
		t.Fatalf("failed Refresh = %+v, want the stale 11", *s)
	}
}

// pausingMap blocks a Lookup after it read the map, while pause is set,
// until the test releases it.
type pausingMap struct {
	*fakeMap
	mu      sync.Mutex
	pause   bool
	paused  chan struct{}
	release chan struct{}
}

func (p *pausingMap) Lookup(key, value []byte, flags uint64) error {
	err := p.fakeMap.Lookup(key, value, flags)
	p.mu.Lock()
	pause := p.pause
	p.pause = false
	p.mu.Unlock()
	if pause {
		p.paused <- struct{}{}
		<-p.release
	}
	return err
}

// newPausingCached returns a Cached over a pausing map holding key 1 with
// count 10, and the map.
func newPausingCached(t *testing.T, opts *CachedOpts) (*Cached[uint32, procStat], *pausingMap) {
	t.Helper()
	p := &pausingMap{
		fakeMap: newFakeMap(libbpf.BPF_MAP_TYPE_HASH, 4, 16, 8),
		paused:  make(chan struct{}),
		release: make(chan struct{}),
	}
	p.put(native(uint32(1)), native(uint64(10), uint64(10)))
	m, err := NewMap[uint32, procStat](p)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewCached(m, opts)
	if err != nil {
		t.Fatal(err)
	}
	return c, p
}

// pauseNext makes the next Lookup wait after its read.
func (p *pausingMap) pauseNext() {
	p.mu.Lock()
	p.pause = true
	p.mu.Unlock()
}

// TestCachedOneRefreshAtATime holds a refresh inside its map read while
// other callers ask: they get the old snapshot without reading the map.
func TestCachedOneRefreshAtATime(t *testing.T) {
	c, p := newPausingCached(t, nil)
	first, err := c.Get(1)
	if err != nil {
		t.Fatal(err)
	}
	p.pauseNext()
	done := make(chan *cache.Snapshot[procStat])
	go func() {
		s, _ := c.Refresh(1)
		done <- s
	}()
	<-p.paused

	before := p.lookupCount()
	for _, get := range []func(uint32) (*cache.Snapshot[procStat], error){c.Get, c.GetAsync, c.Refresh} {
		if s, err := get(1); s != first || err != nil {
			t.Fatalf("call during a refresh = %+v, %v; want the first snapshot", s, err)
		}
	}
	if got := p.lookupCount(); got != before {
		t.Fatalf("%d map reads during a refresh, want none", got-before)
	}
	close(p.release)
	if s := <-done; s == first {
		t.Fatal("the refresh did not publish a new snapshot")
	}
}

// TestCachedUpdateDuringColdLoad holds a cold read of the old value while
// Update writes a new one. The read must not cache the old value.
func TestCachedUpdateDuringColdLoad(t *testing.T) {
	c, p := newPausingCached(t, nil)
	p.pauseNext()
	done := make(chan *cache.Snapshot[procStat])
	go func() {
		s, _ := c.Get(1)
		done <- s
	}()
	<-p.paused
	if err := c.Update(1, procStat{Count: 20}, libbpf.BPF_ANY); err != nil {
		t.Fatal(err)
	}
	close(p.release)
	if s := <-done; s.Value.Count != 10 {
		t.Fatalf("the racing Get returned %d, want the 10 it read", s.Value.Count)
	}
	if keys := c.CachedKeys(); len(keys) != 0 {
		t.Fatalf("CachedKeys = %v; the stale read was cached", keys)
	}
	if s, err := c.Get(1); err != nil || s.Value.Count != 20 {
		t.Fatalf("Get after the race = %+v, %v; want 20", s, err)
	}
}

func TestCachedUpdateAndDeleteInvalidate(t *testing.T) {
	f := newCachedFixture(t, nil)
	f.set(t, 1, 10)
	f.get(t, 1, 10)

	if err := f.c.Update(1, procStat{Count: 11}, libbpf.BPF_ANY); err != nil {
		t.Fatal(err)
	}
	if keys := f.c.CachedKeys(); len(keys) != 0 {
		t.Fatalf("CachedKeys after Update = %v, want none", keys)
	}
	f.get(t, 1, 11)

	// A failed write leaves the cache.
	wantErrno(t, "Update NOEXIST", f.c.Update(1, procStat{Count: 12}, libbpf.BPF_NOEXIST), unix.EEXIST)
	if keys := f.c.CachedKeys(); !slices.Equal(keys, []uint32{1}) {
		t.Fatalf("CachedKeys after a failed Update = %v, want [1]", keys)
	}

	if err := f.c.Delete(1, 0); err != nil {
		t.Fatal(err)
	}
	if keys := f.c.CachedKeys(); len(keys) != 0 {
		t.Fatalf("CachedKeys after Delete = %v, want none", keys)
	}
	if _, err := f.c.Get(1); !errors.Is(err, unix.ENOENT) {
		t.Fatalf("Get after Delete = %v, want ENOENT", err)
	}

	// A key gone from the map but still cached is dropped by Delete's
	// ENOENT, which is returned.
	f.set(t, 2, 5)
	f.get(t, 2, 5)
	if err := f.m.Delete(2, 0); err != nil {
		t.Fatal(err)
	}
	wantErrno(t, "Delete of a key the map lost", f.c.Delete(2, 0), unix.ENOENT)
	if keys := f.c.CachedKeys(); len(keys) != 0 {
		t.Fatalf("CachedKeys after Delete's ENOENT = %v, want none", keys)
	}
}

func TestCachedMaxEntriesAndKeys(t *testing.T) {
	f := newCachedFixture(t, &CachedOpts{MaxEntries: 2})
	for k := range uint32(3) {
		f.set(t, k, uint64(k))
		f.get(t, k, uint64(k))
	}
	if keys := f.c.CachedKeys(); !slices.Equal(keys, []uint32{2, 1}) {
		t.Fatalf("CachedKeys = %v, want [2 1]", keys)
	}
	if keys, err := f.c.Keys(); err != nil || !slices.Equal(keys, []uint32{0, 1, 2}) {
		t.Fatalf("Keys = %v, %v; want the map's [0 1 2]", keys, err)
	}
	f.c.Purge()
	if keys := f.c.CachedKeys(); len(keys) != 0 {
		t.Fatalf("CachedKeys after Purge = %v, want none", keys)
	}
}

func TestCachedLookupBypasses(t *testing.T) {
	f := newCachedFixture(t, nil)
	f.set(t, 1, 10)
	f.get(t, 1, 10)
	f.set(t, 1, 11)
	if v, err := f.c.Lookup(1); err != nil || v.Count != 11 {
		t.Fatalf("Lookup = %+v, %v; want 11", v, err)
	}
	var v procStat
	if err := f.c.LookupInto(1, &v); err != nil || v.Count != 11 {
		t.Fatalf("LookupInto = %+v, %v; want 11", v, err)
	}
	f.wantLookups(t, 3)
	// The cache still holds what Get read.
	f.get(t, 1, 10)
}

// TestCachedConcurrent runs every Cached call from several goroutines over
// a few keys, with a TTL short enough to refresh often. It checks that
// every snapshot is whole; data races need -race to show.
func TestCachedConcurrent(t *testing.T) {
	fake := newFakeMap(libbpf.BPF_MAP_TYPE_HASH, 4, 16, 8)
	m, err := NewMap[uint32, procStat](fake)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewCached(m, &CachedOpts{MaxEntries: 3, TTL: time.Microsecond})
	if err != nil {
		t.Fatal(err)
	}
	for k := range uint32(4) {
		fake.put(native(k), native(uint64(k), uint64(k)))
	}
	var wg sync.WaitGroup
	for w := range 8 {
		wg.Go(func() {
			for i := range 300 {
				k := uint32((w + i) % 4)
				var s *cache.Snapshot[procStat]
				switch i % 6 {
				case 0:
					s, _ = c.Get(k)
				case 1:
					s, _ = c.GetAsync(k)
				case 2:
					s, _ = c.Refresh(k)
				case 3:
					_ = c.Update(k, procStat{Count: uint64(i), Last: uint64(i)}, libbpf.BPF_ANY)
				case 4:
					c.CachedKeys()
				default:
					if i%60 == 5 {
						c.Purge()
					}
				}
				if s != nil && s.Value.Count != s.Value.Last {
					t.Errorf("torn snapshot %+v", s.Value)
				}
			}
		})
	}
	wg.Wait()
	c.Wait()
}

// poison decodes like a uint64 and panics on the value 0xdead, a stand-in
// for a BPFCodec that panics.
type poison struct{ N uint64 }

func (p *poison) BPFSize() int { return 8 }

func (p *poison) MarshalBPF(dst []byte) error {
	binary.NativeEndian.PutUint64(dst, p.N)
	return nil
}

func (p *poison) UnmarshalBPF(src []byte) error {
	if p.N = binary.NativeEndian.Uint64(src); p.N == 0xdead {
		panic("poisoned value")
	}
	return nil
}

// TestCachedRefreshPanicOpensGate panics inside a refresh's decode. The
// panic reaches the caller, and the key's gate is open again, so the next
// refresh runs.
func TestCachedRefreshPanicOpensGate(t *testing.T) {
	fake := newFakeMap(libbpf.BPF_MAP_TYPE_HASH, 4, 8, 4)
	m, err := NewMap[uint32, poison](fake)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewCached(m, nil)
	if err != nil {
		t.Fatal(err)
	}
	fake.put(native(uint32(1)), native(uint64(1)))
	if _, err := c.Get(1); err != nil {
		t.Fatal(err)
	}

	fake.put(native(uint32(1)), native(uint64(0xdead)))
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("Refresh of a poisoned value did not panic")
			}
		}()
		c.Refresh(1)
	}()

	fake.put(native(uint32(1)), native(uint64(2)))
	if s, err := c.Refresh(1); err != nil || s.Value.N != 2 {
		t.Fatalf("Refresh after the panic = %+v, %v; want 2", s, err)
	}
}

// TestCachedGetAsyncPanicPublishesStale panics inside a background refresh.
// The panic must not take the process down; the key keeps its last value,
// marked stale with the panic in Err.
func TestCachedGetAsyncPanicPublishesStale(t *testing.T) {
	fake := newFakeMap(libbpf.BPF_MAP_TYPE_HASH, 4, 8, 4)
	m, err := NewMap[uint32, poison](fake)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewCached(m, &CachedOpts{TTL: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	clock := &fakeClock{now: time.Unix(1000, 0)}
	c.now = clock.Now

	fake.put(native(uint32(1)), native(uint64(1)))
	if _, err := c.Get(1); err != nil {
		t.Fatal(err)
	}
	fake.put(native(uint32(1)), native(uint64(0xdead)))
	clock.advance(time.Second)
	if _, err := c.GetAsync(1); err != nil {
		t.Fatalf("GetAsync = %v", err)
	}
	c.Wait()

	s, err := c.Get(1)
	if err != nil {
		t.Fatalf("Get after the background panic = %v", err)
	}
	if s.Value.N != 1 || !s.Stale || s.Err == nil || !strings.Contains(s.Err.Error(), "panic") {
		t.Fatalf("snapshot after the background panic = %+v, want the old value, Stale and a panic error", *s)
	}
}
