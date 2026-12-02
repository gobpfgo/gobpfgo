// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package cache

import (
	"container/list"
	"fmt"
	"sync"
)

// Cache is a fixed-size LRU from K to V, safe for concurrent use.
//
// Get and Add mark a key as the most recently used; Add evicts the least
// recently used key when the cache is full. The cache holds one mutex for
// the length of each call and calls no code of the caller's, so nothing
// slow ever runs under it.
type Cache[K comparable, V any] struct {
	mu         sync.Mutex
	maxEntries int
	order      *list.List // of *item[K, V], most recently used first
	items      map[K]*list.Element
}

// item is one key and its value, the payload of an order list element.
type item[K comparable, V any] struct {
	key   K
	value V
}

// New returns an empty cache that holds at most maxEntries keys. It returns
// an error when maxEntries is not positive.
func New[K comparable, V any](maxEntries int) (*Cache[K, V], error) {
	if maxEntries <= 0 {
		return nil, fmt.Errorf("cache: max entries %d, want a positive number", maxEntries)
	}
	return &Cache[K, V]{
		maxEntries: maxEntries,
		order:      list.New(),
		items:      make(map[K]*list.Element),
	}, nil
}

// Get returns the value cached for k and marks k as the most recently used.
// The second result is false, with the zero V, when k is not cached.
func (c *Cache[K, V]) Get(k K) (V, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.items[k]
	if !ok {
		var zero V
		return zero, false
	}
	c.order.MoveToFront(el)
	return el.Value.(*item[K, V]).value, true
}

// Add caches v for k, replacing the value of a cached k, and marks k as the
// most recently used. When the cache already holds its maximum, adding a
// new key evicts the least recently used one.
func (c *Cache[K, V]) Add(k K, v V) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[k]; ok {
		el.Value.(*item[K, V]).value = v
		c.order.MoveToFront(el)
		return
	}
	c.items[k] = c.order.PushFront(&item[K, V]{key: k, value: v})
	if c.order.Len() > c.maxEntries {
		c.removeElement(c.order.Back())
	}
}

// Delete removes k from the cache. Deleting a key the cache does not hold
// does nothing.
func (c *Cache[K, V]) Delete(k K) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[k]; ok {
		c.removeElement(el)
	}
}

// Keys returns the cached keys, most recently used first. They are the keys
// this cache holds, not the keys of the map it caches. Keys does not change
// the order.
func (c *Cache[K, V]) Keys() []K {
	c.mu.Lock()
	defer c.mu.Unlock()
	keys := make([]K, 0, c.order.Len())
	for el := c.order.Front(); el != nil; el = el.Next() {
		keys = append(keys, el.Value.(*item[K, V]).key)
	}
	return keys
}

// Len returns the number of cached keys.
func (c *Cache[K, V]) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.order.Len()
}

// Purge removes every key.
func (c *Cache[K, V]) Purge() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.order.Init()
	clear(c.items)
}

// removeElement drops el from the list and the index. The caller holds mu.
func (c *Cache[K, V]) removeElement(el *list.Element) {
	c.order.Remove(el)
	delete(c.items, el.Value.(*item[K, V]).key)
}
