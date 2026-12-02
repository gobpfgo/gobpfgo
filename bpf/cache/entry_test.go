// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package cache

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestEntryLoadsWhatItHolds(t *testing.T) {
	var zero Entry[int]
	if s := zero.Load(); s != nil {
		t.Fatalf("zero Entry Load = %v, want nil", s)
	}
	first := &Snapshot[int]{Value: 1}
	e := NewEntry(first)
	if s := e.Load(); s != first {
		t.Fatalf("Load = %p, want %p", s, first)
	}
}

func TestEntryRefreshGate(t *testing.T) {
	e := NewEntry(&Snapshot[int]{Value: 1})
	if !e.TryRefresh() {
		t.Fatal("first TryRefresh = false, want true")
	}
	if e.TryRefresh() {
		t.Fatal("second TryRefresh = true while the gate is held")
	}

	second := &Snapshot[int]{Value: 2}
	e.Publish(second)
	if s := e.Load(); s != second {
		t.Fatalf("Load after Publish = %v, want %v", s, second)
	}
	// Publish opened the gate; EndRefresh after it is harmless.
	e.EndRefresh()
	if !e.TryRefresh() {
		t.Fatal("TryRefresh after Publish = false, want true")
	}
	e.EndRefresh()
	e.EndRefresh()
	if s := e.Load(); s != second {
		t.Fatalf("EndRefresh changed the snapshot to %v", s)
	}
	if !e.TryRefresh() {
		t.Fatal("TryRefresh after EndRefresh = false, want true")
	}
}

func TestEntryPublishNilKeepsSnapshot(t *testing.T) {
	first := &Snapshot[int]{Value: 1}
	e := NewEntry(first)
	e.TryRefresh()
	e.Publish(nil)
	if s := e.Load(); s != first {
		t.Fatalf("Load after Publish(nil) = %v, want %v", s, first)
	}
	if !e.TryRefresh() {
		t.Fatal("Publish(nil) left the gate closed")
	}
}

func TestSnapshotFields(t *testing.T) {
	loaded := time.Unix(100, 0)
	attempted := time.Unix(200, 0)
	failure := errors.New("gone")
	s := Snapshot[string]{
		Value:       "last",
		LoadedAt:    loaded,
		AttemptedAt: attempted,
		Stale:       true,
		Err:         failure,
	}
	e := NewEntry(&s)
	got := e.Load()
	if got.Value != "last" || !got.LoadedAt.Equal(loaded) || !got.AttemptedAt.Equal(attempted) ||
		!got.Stale || !errors.Is(got.Err, failure) {
		t.Fatalf("Load = %+v, want %+v", *got, s)
	}
}

// TestEntryOneWriter races many goroutines for the gate while readers load.
// At most one writer may hold the gate at a time, and every reader sees a
// whole snapshot. Data races need -race to show.
func TestEntryOneWriter(t *testing.T) {
	const goroutines = 16
	e := NewEntry(&Snapshot[[2]int]{})
	var holders, wins atomic.Int32
	var wg sync.WaitGroup
	for range goroutines {
		wg.Go(func() {
			for range 500 {
				if s := e.Load(); s.Value[0] != s.Value[1] {
					t.Errorf("torn snapshot %v", s.Value)
				}
				if !e.TryRefresh() {
					continue
				}
				if n := holders.Add(1); n != 1 {
					t.Errorf("%d writers hold the gate", n)
				}
				v := wins.Add(1)
				holders.Add(-1)
				e.Publish(&Snapshot[[2]int]{Value: [2]int{int(v), int(v)}})
			}
		})
	}
	wg.Wait()
	if wins.Load() == 0 {
		t.Fatal("no writer won the gate")
	}
	if got := e.Load().Value[0]; got != int(wins.Load()) {
		t.Fatalf("last value = %d, want %d", got, wins.Load())
	}
}
