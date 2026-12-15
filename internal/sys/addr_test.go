// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package sys

import "testing"

// TestAddr checks the address helper: 0 for an empty slice, addresses one
// byte apart for neighboring bytes, and no allocation per call, which the
// map element commands rely on.
func TestAddr(t *testing.T) {
	b := make([]byte, 16)

	if got := addr(nil); got != 0 {
		t.Errorf("addr(nil) = %#x, want 0", got)
	}
	if got := addr(b[:0]); got != 0 {
		t.Errorf("addr of an empty slice = %#x, want 0", got)
	}
	if addr(b) == 0 {
		t.Fatal("addr of a 16-byte slice is 0")
	}
	if d := addr(b[5:]) - addr(b); d != 5 {
		t.Errorf("addr(b[5:]) - addr(b) = %d, want 5", d)
	}
	if allocs := testing.AllocsPerRun(100, func() { _ = addr(b) }); allocs != 0 {
		t.Errorf("addr allocates %v times per call, want 0", allocs)
	}
}

// TestAddrOf checks that the exported address is addr's: 0 for an empty
// slice and the address of the first byte otherwise.
func TestAddrOf(t *testing.T) {
	b := make([]byte, 8)
	if got := AddrOf(nil); got != 0 {
		t.Errorf("AddrOf(nil) = %#x, want 0", got)
	}
	if got, want := AddrOf(b[3:]), uint64(addr(b))+3; got != want {
		t.Errorf("AddrOf(b[3:]) = %#x, want %#x", got, want)
	}
}
