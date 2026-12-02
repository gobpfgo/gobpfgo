// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package cache_test

import (
	"fmt"
	"time"

	"github.com/gobpfgo/gobpfgo/bpf/cache"
)

// An LRU of two keys: reading a marks it as recently used, so adding c
// evicts b.
func ExampleCache() {
	c, err := cache.New[string, int](2)
	if err != nil {
		panic(err)
	}
	c.Add("a", 1)
	c.Add("b", 2)
	c.Get("a")
	c.Add("c", 3)
	fmt.Println(c.Keys())
	// Output: [c a]
}

// One writer refreshes an Entry while readers keep loading the old
// Snapshot; the writer reads the source outside any lock and publishes a
// new Snapshot.
func ExampleEntry() {
	start := time.Unix(1000, 0)
	e := cache.NewEntry(&cache.Snapshot[uint64]{Value: 10, LoadedAt: start, AttemptedAt: start})

	if e.TryRefresh() {
		// Only this caller refreshes; others see the old Snapshot.
		fmt.Println("refreshing, readers see", e.Load().Value)
		now := start.Add(time.Second)
		e.Publish(&cache.Snapshot[uint64]{Value: 11, LoadedAt: now, AttemptedAt: now})
	}
	fmt.Println("after publish", e.Load().Value)
	// Output:
	// refreshing, readers see 10
	// after publish 11
}
