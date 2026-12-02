// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package typed

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"
)

// mustCodec returns the codec of T or fails the test.
func mustCodec[T any](t *testing.T) *Codec[T] {
	t.Helper()
	c, err := NewCodec[T]()
	if err != nil {
		t.Fatalf("NewCodec[%v]: %v", reflect.TypeFor[T](), err)
	}
	return c
}

// checkEncoding encodes v, requires want, decodes want and requires the
// result to equal v.
func checkEncoding[T any](t *testing.T, v T, want []byte) {
	t.Helper()
	c := mustCodec[T](t)
	if c.Size() != len(want) {
		t.Fatalf("Size = %d, want %d", c.Size(), len(want))
	}
	got := make([]byte, c.Size())
	if err := c.Marshal(got, &v); err != nil {
		t.Fatalf("Marshal(%+v): %v", v, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("Marshal(%+v) = % x, want % x", v, got, want)
	}
	var back T
	if err := c.Unmarshal(want, &back); err != nil {
		t.Fatalf("Unmarshal(% x): %v", want, err)
	}
	if !reflect.DeepEqual(back, v) {
		t.Fatalf("Unmarshal(% x) = %+v, want %+v", want, back, v)
	}
}

// native returns the bytes of the integers in the native byte order.
func native(values ...any) []byte {
	var b []byte
	for _, v := range values {
		b, _ = binary.Append(b, binary.NativeEndian, v)
	}
	return b
}

func TestCodecIntegersAndBool(t *testing.T) {
	type ints struct {
		A uint8
		B int16
		C uint32 `bpf:"endian=be"`
		D int64  `bpf:"endian=le"`
		E bool
		F int32
	}
	v := ints{A: 0xab, B: -2, C: 0x01020304, D: -3, E: true, F: -4}
	want := []byte{0xab}
	want = append(want, native(int16(-2))...)
	want = append(want, 0x01, 0x02, 0x03, 0x04)
	want = binary.LittleEndian.AppendUint64(want, 0xfffffffffffffffd)
	want = append(want, 1)
	want = append(want, native(int32(-4))...)
	checkEncoding(t, v, want)
}

func TestCodecBoolDecodesNonZero(t *testing.T) {
	c := mustCodec[bool](t)
	var v bool
	if err := c.Unmarshal([]byte{7}, &v); err != nil || !v {
		t.Fatalf("Unmarshal([7]) = %v, %v; want true", v, err)
	}
}

func TestCodecScalarRoots(t *testing.T) {
	checkEncoding(t, uint32(0xdeadbeef), native(uint32(0xdeadbeef)))
	checkEncoding(t, [4]byte{1, 2, 3, 4}, []byte{1, 2, 3, 4})
	type id uint16
	checkEncoding(t, id(7), native(uint16(7)))
}

func TestCodecArraysAndNesting(t *testing.T) {
	type inner struct {
		X uint8
		Y uint16 `bpf:"endian=be"`
	}
	type outer struct {
		Ports [2]uint16 `bpf:"endian=be"`
		Pairs [2]inner
		Comm  [4]byte
	}
	v := outer{Ports: [2]uint16{80, 443}, Pairs: [2]inner{{1, 2}, {3, 4}}, Comm: [4]byte{'s', 's', 'h', 0}}
	want := []byte{0, 80, 0x01, 0xbb, 1, 0, 2, 3, 0, 4, 's', 's', 'h', 0}
	checkEncoding(t, v, want)
}

func TestCodecPadding(t *testing.T) {
	type padded struct {
		A uint8
		_ [3]byte
		B uint32
	}
	c := mustCodec[padded](t)
	dst := bytes.Repeat([]byte{0xff}, c.Size())
	if err := c.Marshal(dst, &padded{A: 1, B: 2}); err != nil {
		t.Fatal(err)
	}
	if want := append([]byte{1, 0, 0, 0}, native(uint32(2))...); !bytes.Equal(dst, want) {
		t.Fatalf("Marshal = % x, want % x", dst, want)
	}
	// Decoding skips the padding bytes, whatever they hold.
	var v padded
	src := append([]byte{9, 0xee, 0xee, 0xee}, native(uint32(5))...)
	if err := c.Unmarshal(src, &v); err != nil || v.A != 9 || v.B != 5 {
		t.Fatalf("Unmarshal = %+v, %v; want A 9, B 5", v, err)
	}
}

func TestCodecIP(t *testing.T) {
	type addrs struct {
		V4 net.IP `bpf:"type=ip4"`
		V6 net.IP `bpf:"type=ip6"`
	}
	v6 := net.ParseIP("2001:db8::1")
	v := addrs{V4: net.IP{192, 0, 2, 1}, V6: v6}
	checkEncoding(t, v, append([]byte{192, 0, 2, 1}, v6...))

	c := mustCodec[addrs](t)
	buf := make([]byte, c.Size())
	// The 16-byte form of an IPv4 address fits ip4; ip6 takes it mapped.
	mapped := addrs{V4: net.ParseIP("192.0.2.7"), V6: net.ParseIP("192.0.2.8")}
	if err := c.Marshal(buf, &mapped); err != nil {
		t.Fatal(err)
	}
	want := append([]byte{192, 0, 2, 7}, net.ParseIP("::ffff:192.0.2.8")...)
	if !bytes.Equal(buf, want) {
		t.Fatalf("Marshal = % x, want % x", buf, want)
	}
	// A nil address is zeros.
	if err := c.Marshal(buf, &addrs{}); err != nil || !bytes.Equal(buf, make([]byte, 20)) {
		t.Fatalf("Marshal(nil IPs) = % x, %v; want zeros", buf, err)
	}
	err := c.Marshal(buf, &addrs{V4: v6})
	if err == nil || !strings.Contains(err.Error(), "V4: 2001:db8::1 is not an IPv4 address") {
		t.Fatalf("Marshal(IPv6 in ip4) = %v, want an error naming V4", err)
	}
	if err := c.Marshal(buf, &addrs{V6: net.IP{1, 2, 3}}); err == nil {
		t.Fatal("Marshal of a 3-byte IP succeeded")
	}
}

func TestCodecMAC(t *testing.T) {
	type macs struct {
		Six   net.HardwareAddr `bpf:"type=mac"`
		Eight net.HardwareAddr `bpf:"type=mac,size=8"`
	}
	mac := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x01}
	v := macs{Six: mac, Eight: net.HardwareAddr{1, 2, 3, 4, 5, 6, 7, 8}}
	checkEncoding(t, v, []byte{2, 0, 0, 0, 0, 1, 1, 2, 3, 4, 5, 6, 7, 8})

	c := mustCodec[macs](t)
	buf := make([]byte, c.Size())
	if err := c.Marshal(buf, &macs{Eight: mac}); err != nil {
		t.Fatal(err)
	}
	if want := []byte{0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 1, 0, 0}; !bytes.Equal(buf, want) {
		t.Fatalf("Marshal(6-byte MAC in 8) = % x, want % x", buf, want)
	}
	if err := c.Marshal(buf, &macs{Six: net.HardwareAddr{1, 2, 3, 4, 5, 6, 7}}); err == nil {
		t.Fatal("Marshal of a 7-byte MAC into 6 bytes succeeded")
	}
}

func TestCodecString(t *testing.T) {
	type named struct {
		Comm string `bpf:"type=string,size=8"`
	}
	checkEncoding(t, named{Comm: "bash"}, []byte{'b', 'a', 's', 'h', 0, 0, 0, 0})
	checkEncoding(t, named{}, make([]byte, 8))

	c := mustCodec[named](t)
	buf := make([]byte, 8)
	if err := c.Marshal(buf, &named{Comm: "longer-than-eight"}); err != nil {
		t.Fatal(err)
	}
	if want := []byte("longer-\x00"); !bytes.Equal(buf, want) {
		t.Fatalf("Marshal(long) = %q, want %q", buf, want)
	}
	for _, tc := range []struct {
		src  string
		want string
	}{
		{"ab\x00cdefg", "ab"},
		{"abcdefgh", "abcdefgh"},
	} {
		var v named
		if err := c.Unmarshal([]byte(tc.src), &v); err != nil || v.Comm != tc.want {
			t.Errorf("Unmarshal(%q) = %q, %v; want %q", tc.src, v.Comm, err, tc.want)
		}
	}
}

func TestCodecBytes(t *testing.T) {
	type blob struct {
		Data []byte `bpf:"type=bytes,size=4"`
	}
	checkEncoding(t, blob{Data: []byte{1, 2, 3, 4}}, []byte{1, 2, 3, 4})

	c := mustCodec[blob](t)
	buf := make([]byte, 4)
	if err := c.Marshal(buf, &blob{Data: []byte{9}}); err != nil || !bytes.Equal(buf, []byte{9, 0, 0, 0}) {
		t.Fatalf("Marshal(short) = % x, %v; want 09 00 00 00", buf, err)
	}
	if err := c.Marshal(buf, &blob{Data: []byte{1, 2, 3, 4, 5}}); err == nil {
		t.Fatal("Marshal of 5 bytes into 4 succeeded")
	}
	// A decode gives all four bytes in a copy that does not alias src.
	src := []byte{5, 6, 0, 0}
	var v blob
	if err := c.Unmarshal(src, &v); err != nil || !bytes.Equal(v.Data, src) {
		t.Fatalf("Unmarshal = % x, %v", v.Data, err)
	}
	src[0] = 0
	if v.Data[0] != 5 {
		t.Fatal("decoded slice aliases the source")
	}
}

func TestCodecTimeAndDuration(t *testing.T) {
	type times struct {
		At     time.Time `bpf:"type=time"`
		BE     time.Time `bpf:"type=time,endian=be"`
		Plain  time.Duration
		Tagged time.Duration `bpf:"type=duration"`
	}
	at := time.Unix(1, 5)
	v := times{At: at, BE: at, Plain: time.Second, Tagged: -time.Millisecond}
	want := native(int64(1_000_000_005))
	want = binary.BigEndian.AppendUint64(want, 1_000_000_005)
	want = append(want, native(int64(time.Second), int64(-time.Millisecond))...)
	checkEncoding(t, v, want)

	// The zero Time is 0 both ways.
	checkEncoding(t, times{}, make([]byte, 32))

	c := mustCodec[times](t)
	far := times{At: time.Date(3000, 1, 1, 0, 0, 0, 0, time.UTC)}
	if err := c.Marshal(make([]byte, 32), &far); err == nil || !strings.Contains(err.Error(), "At:") {
		t.Fatalf("Marshal(year 3000) = %v, want an error naming At", err)
	}
}

// nibbles packs two 4-bit fields into one byte, a bitfield through BPFCodec.
type nibbles struct{ Lo, Hi uint8 }

func (n *nibbles) BPFSize() int { return 1 }

func (n *nibbles) MarshalBPF(dst []byte) error {
	dst[0] = n.Lo&0x0f | n.Hi<<4
	return nil
}

func (n *nibbles) UnmarshalBPF(src []byte) error {
	if src[0] == 0xff {
		return errors.New("reserved value")
	}
	n.Lo, n.Hi = src[0]&0x0f, src[0]>>4
	return nil
}

// grower changes its size with its value, which the codec refuses.
type grower struct{ N int8 }

func (g grower) BPFSize() int                { return 1 + int(g.N) }
func (g grower) MarshalBPF(dst []byte) error { return nil }
func (g grower) UnmarshalBPF([]byte) error   { return nil }

func TestCodecBPFCodec(t *testing.T) {
	type flags struct {
		Bits nibbles
		Tail uint8
	}
	checkEncoding(t, flags{Bits: nibbles{Lo: 3, Hi: 5}, Tail: 9}, []byte{0x53, 9})
	checkEncoding(t, nibbles{Lo: 1, Hi: 2}, []byte{0x21})

	c := mustCodec[flags](t)
	var v flags
	err := c.Unmarshal([]byte{0xff, 0}, &v)
	if err == nil || !strings.Contains(err.Error(), "Bits: reserved value") {
		t.Fatalf("Unmarshal(0xff) = %v, want the codec's error naming Bits", err)
	}

	g := mustCodec[grower](t)
	err = g.Marshal(make([]byte, 1), &grower{N: 1})
	var layout *LayoutError
	if !errors.As(err, &layout) || layout.Role != "BPFSize" || layout.Expected != 1 || layout.Actual != 2 {
		t.Fatalf("Marshal of a grown BPFCodec = %v, want a BPFSize *LayoutError 1 vs 2", err)
	}
}

func TestCodecBufferSize(t *testing.T) {
	c := mustCodec[uint32](t)
	var v uint32
	for _, err := range []error{
		c.Marshal(make([]byte, 3), &v),
		c.Unmarshal(make([]byte, 5), &v),
		c.DecodeVolatile(make([]byte, 0), &v),
	} {
		var layout *LayoutError
		if !errors.Is(err, ErrLayout) || !errors.As(err, &layout) || layout.Expected != 4 {
			t.Errorf("err = %v, want a *LayoutError expecting 4 bytes", err)
		}
	}
	if err := c.Marshal(make([]byte, 4), nil); err == nil {
		t.Error("Marshal of a nil pointer succeeded")
	}
	if err := c.Unmarshal(make([]byte, 4), nil); err == nil {
		t.Error("Unmarshal into a nil pointer succeeded")
	}
}

func TestCodecFields(t *testing.T) {
	type flow struct {
		SrcAddr  net.IP `bpf:"type=ip4"`
		Dst_Port uint16 `bpf:"endian=be"`
		_        [2]byte
		Bytes    uint64 `bpf:"name=byte_count,volatile"`
	}
	want := []Field{
		{Name: "SrcAddr", CName: "srcaddr", Offset: 0, Size: 4},
		{Name: "Dst_Port", CName: "dstport", Offset: 4, Size: 2},
		{Name: "_", Offset: 6, Size: 2},
		{Name: "Bytes", CName: "byte_count", Offset: 8, Size: 8, Volatile: true},
	}
	if got := mustCodec[flow](t).Fields(); !reflect.DeepEqual(got, want) {
		t.Fatalf("Fields = %+v, want %+v", got, want)
	}
	if got := mustCodec[uint64](t).Fields(); got != nil {
		t.Fatalf("Fields of uint64 = %+v, want nil", got)
	}
}
