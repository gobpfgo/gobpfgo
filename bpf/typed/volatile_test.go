// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package typed

import (
	"net"
	"reflect"
	"testing"
)

// counters is a nested struct whose own volatile tag the parent ignores.
type counters struct {
	Packets uint64 `bpf:"volatile"`
	Bytes   uint64
}

// flowState has fixed fields and volatile ones, one of them a nested struct.
type flowState struct {
	Src      net.IP `bpf:"type=ip4"`
	Port     uint16
	Seen     uint32   `bpf:"volatile"`
	Totals   counters `bpf:"volatile"`
	Unmarked counters
}

// stateBytes encodes s with the flowState codec.
func stateBytes(t *testing.T, s flowState) []byte {
	t.Helper()
	b, err := encode(mustCodec[flowState](t), &s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestMergeVolatile(t *testing.T) {
	c := mustCodec[flowState](t)
	dst := flowState{Src: net.IP{10, 0, 0, 1}, Port: 80, Seen: 1, Totals: counters{1, 1}, Unmarked: counters{1, 1}}
	src := flowState{Src: net.IP{10, 0, 0, 2}, Port: 81, Seen: 2, Totals: counters{2, 2}, Unmarked: counters{2, 2}}
	c.MergeVolatile(&dst, &src)

	// Seen and the whole of Totals come from src; Unmarked keeps its
	// values although counters tags Packets volatile.
	want := flowState{Src: net.IP{10, 0, 0, 1}, Port: 80, Seen: 2, Totals: counters{2, 2}, Unmarked: counters{1, 1}}
	if !reflect.DeepEqual(dst, want) {
		t.Fatalf("MergeVolatile = %+v, want %+v", dst, want)
	}
	c.MergeVolatile(nil, &src)
	c.MergeVolatile(&dst, nil)
}

func TestDecodeVolatile(t *testing.T) {
	c := mustCodec[flowState](t)
	raw := stateBytes(t, flowState{Src: net.IP{10, 0, 0, 9}, Port: 99, Seen: 7, Totals: counters{7, 7}, Unmarked: counters{9, 9}})
	dst := flowState{Src: net.IP{10, 0, 0, 1}, Port: 80, Seen: 1, Totals: counters{1, 1}, Unmarked: counters{1, 1}}
	if err := c.DecodeVolatile(raw, &dst); err != nil {
		t.Fatal(err)
	}
	want := flowState{Src: net.IP{10, 0, 0, 1}, Port: 80, Seen: 7, Totals: counters{7, 7}, Unmarked: counters{1, 1}}
	if !reflect.DeepEqual(dst, want) {
		t.Fatalf("DecodeVolatile = %+v, want %+v", dst, want)
	}
	if err := c.DecodeVolatile(raw, nil); err == nil {
		t.Fatal("DecodeVolatile into nil succeeded")
	}
}

func TestVolatileWithoutVolatileFields(t *testing.T) {
	c := mustCodec[uint32](t)
	dst, src := uint32(1), uint32(2)
	c.MergeVolatile(&dst, &src)
	if err := c.DecodeVolatile([]byte{9, 9, 9, 9}, &dst); err != nil || dst != 1 {
		t.Fatalf("dst = %d, %v; want 1 untouched", dst, err)
	}
}
