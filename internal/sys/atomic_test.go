// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package sys

import (
	"encoding/binary"
	"testing"

	"golang.org/x/sys/unix"
)

func TestAtomic64(t *testing.T) {
	page, err := unix.Mmap(-1, 0, 4096, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON)
	if err != nil {
		t.Fatalf("mmap: %v", err)
	}
	defer unix.Munmap(page)

	const value = 0x1122334455667788
	StoreRelease64(page, value)
	if got := LoadAcquire64(page); got != value {
		t.Fatalf("LoadAcquire64 = %#x, want %#x", got, uint64(value))
	}

	if got := LoadAcquire64(nil); got != 0 {
		t.Fatalf("LoadAcquire64(nil) = %#x, want 0", got)
	}
	StoreRelease64(nil, value)
}

func TestExchangeAcqRel32(t *testing.T) {
	page, err := unix.Mmap(-1, 0, 4096, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON)
	if err != nil {
		t.Fatalf("mmap: %v", err)
	}
	defer unix.Munmap(page)

	binary.NativeEndian.PutUint32(page[8:], 0x80000010)
	binary.NativeEndian.PutUint32(page[12:], 0xaabbccdd)
	if old := ExchangeAcqRel32(page[8:], 0x10); old != 0x80000010 {
		t.Fatalf("ExchangeAcqRel32 returned %#x, want %#x", old, 0x80000010)
	}
	if got := binary.NativeEndian.Uint32(page[8:]); got != 0x10 {
		t.Fatalf("word after the exchange = %#x, want 0x10", got)
	}
	if got := binary.NativeEndian.Uint32(page[12:]); got != 0xaabbccdd {
		t.Fatalf("next word = %#x, want it untouched", got)
	}

	if old := ExchangeAcqRel32(page[:3], 1); old != 0 {
		t.Fatalf("ExchangeAcqRel32 on 3 bytes = %#x, want 0", old)
	}
	if got := binary.NativeEndian.Uint32(page); got != 0 {
		t.Fatalf("short exchange stored %#x", got)
	}
}
