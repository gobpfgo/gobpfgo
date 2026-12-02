// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package cache

import (
	"slices"
	"sync"
	"testing"
)

// newTestCache returns a cache of maxEntries that holds the keys in fill,
// added in order, each with its own value.
func newTestCache(t *testing.T, maxEntries int, fill ...string) *Cache[string, int] {
	t.Helper()
	c, err := New[string, int](maxEntries)
	if err != nil {
		t.Fatalf("New(%d): %v", maxEntries, err)
	}
	for i, k := range fill {
		c.Add(k, i)
	}
	return c
}

// wantKeys fails the test unless c holds want, most recently used first.
func wantKeys(t *testing.T, c *Cache[string, int], want ...string) {
	t.Helper()
	if got := c.Keys(); !slices.Equal(got, want) {
		t.Fatalf("Keys = %q, want %q", got, want)
	}
	if got := c.Len(); got != len(want) {
		t.Fatalf("Len = %d, want %d", got, len(want))
	}
}

func TestNewRefusesNonPositiveSize(t *testing.T) {
	for _, n := range []int{0, -1} {
		if c, err := New[string, int](n); err == nil || c != nil {
			t.Errorf("New(%d) = %v, %v; want nil and an error", n, c, err)
		}
	}
}

func TestCacheOrderAndEviction(t *testing.T) {
	c := newTestCache(t, 3, "a", "b", "c")
	wantKeys(t, c, "c", "b", "a")

	// Get moves a to the front, so b is now the least recently used.
	if v, ok := c.Get("a"); !ok || v != 0 {
		t.Fatalf(`Get("a") = %d, %v; want 0, true`, v, ok)
	}
	wantKeys(t, c, "a", "c", "b")

	c.Add("d", 3)
	wantKeys(t, c, "d", "a", "c")
	if _, ok := c.Get("b"); ok {
		t.Fatal(`Get("b") found the evicted key`)
	}
}

func TestCacheGetMissing(t *testing.T) {
	c := newTestCache(t, 2, "a")
	if v, ok := c.Get("x"); ok || v != 0 {
		t.Fatalf(`Get("x") = %d, %v; want 0, false`, v, ok)
	}
	wantKeys(t, c, "a")
}

func TestCacheAddReplaces(t *testing.T) {
	c := newTestCache(t, 2, "a", "b")
	c.Add("a", 42)
	wantKeys(t, c, "a", "b")
	if v, _ := c.Get("a"); v != 42 {
		t.Fatalf(`Get("a") = %d, want 42`, v)
	}
	// Replacing did not grow the cache, so a third key evicts b only.
	c.Add("c", 7)
	wantKeys(t, c, "c", "a")
}

func TestCacheDelete(t *testing.T) {
	c := newTestCache(t, 3, "a", "b", "c")
	c.Delete("b")
	wantKeys(t, c, "c", "a")
	c.Delete("missing")
	wantKeys(t, c, "c", "a")
	// The freed slot takes a new key without an eviction.
	c.Add("d", 3)
	wantKeys(t, c, "d", "c", "a")
}

func TestCachePurge(t *testing.T) {
	c := newTestCache(t, 3, "a", "b")
	c.Purge()
	wantKeys(t, c)
	c.Add("x", 1)
	wantKeys(t, c, "x")
}

func TestCacheSizeOne(t *testing.T) {
	c := newTestCache(t, 1, "a", "b")
	wantKeys(t, c, "b")
}

// TestCacheConcurrent runs Get, Add, Delete, Keys and Len from several
// goroutines. It checks the size bound; data races need -race to show.
func TestCacheConcurrent(t *testing.T) {
	const (
		workers = 8
		rounds  = 2000
		size    = 16
	)
	c, err := New[int, int](size)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			for i := range rounds {
				k := (w*rounds + i) % (2 * size)
				switch i % 5 {
				case 0, 1:
					c.Add(k, i)
				case 2:
					c.Get(k)
				case 3:
					c.Delete(k)
				default:
					if n := len(c.Keys()); n > size {
						t.Errorf("Keys has %d keys, more than %d", n, size)
					}
				}
			}
		})
	}
	wg.Wait()
	if n := c.Len(); n > size {
		t.Fatalf("Len = %d, more than %d", n, size)
	}
}
