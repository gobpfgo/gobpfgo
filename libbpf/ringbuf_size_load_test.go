// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/sys"
)

// TestRingbufSizeLoad loads ringbuf_size.bpf.o and requires the kernel to
// create each ring buffer map with the size the open rounded, which the
// kernel accepts only as a power-of-2 multiple of the page size, and a
// RingBuffer to map the ring declared with 5000 bytes. The maps whose size
// the kernel refuses, 0 and the sizes past 2 GiB, are not created, nor is
// the user ring buffer on a kernel without user ring buffers.
func TestRingbufSizeLoad(t *testing.T) {
	obj := openProg(t, ringbufSizeObject)
	for _, name := range []string{"rb_zero", "rb_top", "rb_past", "rb_max"} {
		mustSucceed(t, "turn off "+name, BpfMapSetAutocreate(BpfObjectFindMapByName(obj, name), false))
	}
	userRing, err := LibbpfProbeBpfMapType(BPF_MAP_TYPE_USER_RINGBUF)
	skipIfNotPermitted(t, err)
	mustSucceed(t, "probe the USER_RINGBUF map type", err)
	if !userRing {
		mustSucceed(t, "turn off urb_odd", BpfMapSetAutocreate(BpfObjectFindMapByName(obj, "urb_odd"), false))
	}
	loadOrSkip(t, obj)

	for m := BpfObjectNextMap(obj, nil); m != nil; m = BpfObjectNextMap(obj, m) {
		if !BpfMapAutocreate(m) {
			continue
		}
		info, err := sys.MapInfoByFD(BpfMapFD(m))
		mustSucceed(t, "map info of "+BpfMapName(m), err)
		if info.MaxEntries != BpfMapMaxEntries(m) {
			t.Errorf("%s: the kernel's max_entries %d, the open's %d", BpfMapName(m), info.MaxEntries, BpfMapMaxEntries(m))
		}
	}

	rb, err := RingBufferNew(BpfMapFD(BpfObjectFindMapByName(obj, "rb_odd")), func(any, []byte) int { return 0 }, nil, nil)
	mustSucceed(t, "RingBufferNew on rb_odd", err)
	RingBufferFree(rb)
}
