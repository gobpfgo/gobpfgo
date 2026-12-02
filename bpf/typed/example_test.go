// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package typed_test

import (
	"fmt"
	"net"
	"time"

	"github.com/gobpfgo/gobpfgo/bpf"
	"github.com/gobpfgo/gobpfgo/bpf/typed"
	"github.com/gobpfgo/gobpfgo/libbpf"
)

// Flow matches this C struct, whose compiler padding is an explicit field:
//
//	struct flow {
//		__u32 saddr;  // network order
//		__u16 sport;  // network order
//		__u8  pad[2];
//		__u64 bytes;
//	};
type Flow struct {
	SAddr net.IP `bpf:"name=saddr,type=ip4"`
	SPort uint16 `bpf:"name=sport,endian=be"`
	_     [2]byte
	Bytes uint64 `bpf:"volatile"`
}

// The codec writes the fields where the C struct has them.
func ExampleCodec() {
	codec, err := typed.NewCodec[Flow]()
	if err != nil {
		panic(err)
	}
	buf := make([]byte, codec.Size())
	flow := Flow{SAddr: net.IPv4(192, 0, 2, 1), SPort: 443, Bytes: 1500}
	if err := codec.Marshal(buf, &flow); err != nil {
		panic(err)
	}
	fmt.Printf("% x\n", buf[:8])
	for _, f := range codec.Fields() {
		fmt.Println(f.Offset, f.Size, f.Name, f.CName, f.Volatile)
	}
	// Output:
	// c0 00 02 01 01 bb 00 00
	// 0 4 SAddr saddr false
	// 4 2 SPort sport false
	// 6 2 _  false
	// 8 8 Bytes bytes true
}

// A typed view of a hash map of struct flow keyed by a __u32 flow id.
func ExampleNewMap() {
	obj, err := bpf.OpenFile("flows.bpf.o", nil)
	if err != nil {
		panic(err)
	}
	defer obj.Close()
	if err := obj.Load(); err != nil {
		panic(err)
	}

	flows, err := typed.NewMap[uint32, Flow](obj.Map("flows"))
	if err != nil {
		panic(err) // a *typed.LayoutError when Flow is not value_size bytes
	}
	if err := flows.Update(1, Flow{SAddr: net.IPv4(10, 0, 0, 1), SPort: 22}, libbpf.BPF_ANY); err != nil {
		panic(err)
	}
	ids, err := flows.Keys()
	if err != nil {
		panic(err)
	}
	for _, id := range ids {
		flow, err := flows.Lookup(id)
		if err != nil {
			continue // deleted since Keys read it
		}
		fmt.Println(id, flow.SAddr, flow.SPort, flow.Bytes)
	}
}

// Per-process metadata cached for a second at a time in front of a hash
// map keyed by PID.
func ExampleCached() {
	obj, err := bpf.OpenFile("procs.bpf.o", nil)
	if err != nil {
		panic(err)
	}
	defer obj.Close()
	if err := obj.Load(); err != nil {
		panic(err)
	}

	type procInfo struct {
		Comm  string `bpf:"type=string,size=16"`
		Opens uint64 `bpf:"volatile"`
	}
	procs, err := typed.NewMap[uint32, procInfo](obj.Map("procs"))
	if err != nil {
		panic(err)
	}
	cached, err := typed.NewCached(procs, &typed.CachedOpts{TTL: time.Second})
	if err != nil {
		panic(err)
	}

	snap, err := cached.Get(1234)
	switch {
	case snap == nil:
		fmt.Println("not in the map:", err) // a cold miss, nothing cached
	case snap.Stale:
		fmt.Println("last known", snap.Value.Comm, "from", snap.LoadedAt, "refresh failed:", snap.Err)
	default:
		fmt.Println(snap.Value.Comm, snap.Value.Opens)
	}
}
