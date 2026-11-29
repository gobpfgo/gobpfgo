// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"encoding/binary"
	"errors"
	"math"
	"os"
	"strings"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	"golang.org/x/sys/unix"
)

const ringbufSizeObject = "ringbuf_size.bpf.o"

// TestAdjustRingbufSz checks the open's rounding of a ring buffer's size
// for the page sizes Linux uses: 0 and a power-of-2 multiple of the page
// stay, any other size becomes the next such multiple, and a size past the
// largest one that fits in 32 bits stays as declared.
func TestAdjustRingbufSz(t *testing.T) {
	for _, tt := range []struct {
		pageSize, sz, want uint32
	}{
		{4096, 0, 0},
		{4096, 1, 4096},
		{4096, 4095, 4096},
		{4096, 4096, 4096},
		{4096, 4097, 8192},
		{4096, 12288, 16384},
		{4096, 16384, 16384},
		{4096, 1 << 31, 1 << 31},
		{4096, 1<<31 - 1, 1 << 31},
		{4096, 1<<31 + 1, 1<<31 + 1},
		{4096, math.MaxUint32 - 4095, math.MaxUint32 - 4095},
		{4096, math.MaxUint32, math.MaxUint32},
		{16384, 5000, 16384},
		{16384, 3 * 16384, 4 * 16384},
		{16384, 1<<31 - 1, 1 << 31},
		{65536, 1, 65536},
		{65536, 65536, 65536},
		{65536, 3 * 65536, 4 * 65536},
		{65536, 1<<31 + 1, 1<<31 + 1},
	} {
		if got := adjustRingbufSz(tt.sz, tt.pageSize); got != tt.want {
			t.Errorf("adjustRingbufSz(%#x, %d) = %#x, want %#x", tt.sz, tt.pageSize, got, tt.want)
		}
	}
}

// TestOpenRingbufSize compares the maps of ringbuf_size.bpf.o after open
// with libbpf's, which rounded the ring buffer and user ring buffer sizes
// for the fixture host's page size and left the array alone.
func TestOpenRingbufSize(t *testing.T) {
	f := loadOpenFixture(t, "open-ringbuf-size.json")
	if f.PageSize != os.Getpagesize() {
		t.Skipf("the fixture has %d-byte pages, this machine %d", f.PageSize, os.Getpagesize())
	}
	checkOpenFixture(t, openProg(t, ringbufSizeObject), f)
}

// TestLinkerMapDefRingbufSize checks that the linker compares ring buffer
// definitions with their declared max_entries, as libbpf's linker does
// through parse_btf_map_def: rb_pow2 and rb_pages3 of ringbuf_size.bpf.o
// both open as 16 KiB on 4 KiB pages, but their definitions of 16384 and
// 12288 bytes do not match.
func TestLinkerMapDefRingbufSize(t *testing.T) {
	spec, err := btf.Parse(readELFSection(t, progsDir+"/"+ringbufSizeObject, ".BTF"), binary.LittleEndian)
	mustSucceed(t, "parse .BTF", err)
	defs := map[string]*BpfMap{}
	for _, name := range []string{"rb_pow2", "rb_pages3"} {
		v := spec.Find(name, btf.KindVar)
		if v == nil {
			t.Fatalf("no VAR %s", name)
		}
		defs[name], err = linkerMapDef(spec, v.ID, name)
		mustSucceed(t, "linkerMapDef "+name, err)
	}
	if got := defs["rb_pages3"].maxEntries; got != 12288 {
		t.Errorf("rb_pages3 max_entries = %d, want the declared 12288", got)
	}
	err = mapDefsMatch("rb", spec, defs["rb_pow2"], spec, defs["rb_pages3"])
	if !errors.Is(err, unix.EINVAL) || !strings.Contains(err.Error(), "map max_entries mismatch") {
		t.Fatalf("mapDefsMatch = %v, want libbpf's max_entries mismatch", err)
	}
}
