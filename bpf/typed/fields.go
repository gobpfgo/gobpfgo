// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package typed

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"net"
	"reflect"
	"time"
)

// fieldCodec encodes and decodes one value of a fixed size. dst and src are
// exactly size() bytes; Codec.Marshal zeroes its buffer first, so an encoder
// writes only the bytes it owns. v is always addressable and settable.
type fieldCodec interface {
	size() int
	encode(dst []byte, v reflect.Value) error
	decode(src []byte, v reflect.Value) error
}

// intCodec is a sized integer in a fixed byte order, signed or not.
type intCodec struct {
	n      int
	order  binary.ByteOrder
	signed bool
}

func (c intCodec) size() int { return c.n }

func (c intCodec) encode(dst []byte, v reflect.Value) error {
	var u uint64
	if c.signed {
		u = uint64(v.Int())
	} else {
		u = v.Uint()
	}
	switch c.n {
	case 1:
		dst[0] = byte(u)
	case 2:
		c.order.PutUint16(dst, uint16(u))
	case 4:
		c.order.PutUint32(dst, uint32(u))
	default:
		c.order.PutUint64(dst, u)
	}
	return nil
}

func (c intCodec) decode(src []byte, v reflect.Value) error {
	switch {
	case c.n == 1 && c.signed:
		v.SetInt(int64(int8(src[0])))
	case c.n == 1:
		v.SetUint(uint64(src[0]))
	case c.n == 2 && c.signed:
		v.SetInt(int64(int16(c.order.Uint16(src))))
	case c.n == 2:
		v.SetUint(uint64(c.order.Uint16(src)))
	case c.n == 4 && c.signed:
		v.SetInt(int64(int32(c.order.Uint32(src))))
	case c.n == 4:
		v.SetUint(uint64(c.order.Uint32(src)))
	case c.signed:
		v.SetInt(int64(c.order.Uint64(src)))
	default:
		v.SetUint(c.order.Uint64(src))
	}
	return nil
}

// boolCodec is one byte: 1 for true, and any non-zero byte decodes as true.
type boolCodec struct{}

func (boolCodec) size() int { return 1 }

func (boolCodec) encode(dst []byte, v reflect.Value) error {
	if v.Bool() {
		dst[0] = 1
	}
	return nil
}

func (boolCodec) decode(src []byte, v reflect.Value) error {
	v.SetBool(src[0] != 0)
	return nil
}

// byteArrayCodec is a [N]byte, copied as it is.
type byteArrayCodec struct{ n int }

func (c byteArrayCodec) size() int { return c.n }

func (c byteArrayCodec) encode(dst []byte, v reflect.Value) error {
	reflect.Copy(reflect.ValueOf(dst), v)
	return nil
}

func (c byteArrayCodec) decode(src []byte, v reflect.Value) error {
	reflect.Copy(v, reflect.ValueOf(src))
	return nil
}

// arrayCodec is a [N]T of any other element, encoded element by element.
type arrayCodec struct {
	elem fieldCodec
	n    int
}

func (c arrayCodec) size() int { return c.n * c.elem.size() }

func (c arrayCodec) encode(dst []byte, v reflect.Value) error {
	step := c.elem.size()
	for i := range c.n {
		if err := c.elem.encode(dst[i*step:(i+1)*step], v.Index(i)); err != nil {
			return err
		}
	}
	return nil
}

func (c arrayCodec) decode(src []byte, v reflect.Value) error {
	step := c.elem.size()
	for i := range c.n {
		if err := c.elem.decode(src[i*step:(i+1)*step], v.Index(i)); err != nil {
			return err
		}
	}
	return nil
}

// structField is one field of a struct codec at its packed offset. A
// padding field has no codec: it is zero on encode and skipped on decode.
type structField struct {
	index    int
	offset   int
	codec    fieldCodec
	padding  int
	goName   string
	cName    string
	volatile bool
}

func (f structField) size() int {
	if f.codec == nil {
		return f.padding
	}
	return f.codec.size()
}

// structCodec is a struct, its fields packed in declaration order.
type structCodec struct {
	fields []structField
	n      int
}

func (c *structCodec) size() int { return c.n }

func (c *structCodec) encode(dst []byte, v reflect.Value) error {
	for _, f := range c.fields {
		if f.codec == nil {
			continue
		}
		if err := f.codec.encode(dst[f.offset:f.offset+f.size()], v.Field(f.index)); err != nil {
			return inField(f.goName, err)
		}
	}
	return nil
}

func (c *structCodec) decode(src []byte, v reflect.Value) error {
	for _, f := range c.fields {
		if f.codec == nil {
			continue
		}
		if err := f.codec.decode(src[f.offset:f.offset+f.size()], v.Field(f.index)); err != nil {
			return inField(f.goName, err)
		}
	}
	return nil
}

// ipCodec is a net.IP in network order: 4 bytes for type=ip4 and 16 for
// type=ip6. A nil or empty address encodes as zeros.
type ipCodec struct{ n int }

func (c ipCodec) size() int { return c.n }

func (c ipCodec) encode(dst []byte, v reflect.Value) error {
	ip := net.IP(v.Bytes())
	if len(ip) == 0 {
		return nil
	}
	if c.n == net.IPv4len {
		b := ip.To4()
		if b == nil {
			return fmt.Errorf("%v is not an IPv4 address", ip)
		}
		copy(dst, b)
		return nil
	}
	b := ip.To16()
	if b == nil {
		return fmt.Errorf("%v is not an IP address", ip)
	}
	copy(dst, b)
	return nil
}

func (c ipCodec) decode(src []byte, v reflect.Value) error {
	v.SetBytes(bytes.Clone(src))
	return nil
}

// sliceCodec is a byte slice in a field of n bytes: a []byte with
// type=bytes or a net.HardwareAddr with type=mac. A shorter slice is
// zero-padded, a longer one refused, and a decode gives all n bytes.
type sliceCodec struct {
	n    int
	kind string
}

func (c sliceCodec) size() int { return c.n }

func (c sliceCodec) encode(dst []byte, v reflect.Value) error {
	b := v.Bytes()
	if len(b) > c.n {
		return fmt.Errorf("%d-byte %s does not fit its %d-byte field", len(b), c.kind, c.n)
	}
	copy(dst, b)
	return nil
}

func (c sliceCodec) decode(src []byte, v reflect.Value) error {
	v.SetBytes(bytes.Clone(src))
	return nil
}

// stringCodec is a NUL-terminated string in a field of n bytes: at most
// n-1 bytes of the string are written, the rest is zero, and a decode stops
// at the first NUL.
type stringCodec struct{ n int }

func (c stringCodec) size() int { return c.n }

func (c stringCodec) encode(dst []byte, v reflect.Value) error {
	copy(dst[:c.n-1], v.String())
	return nil
}

func (c stringCodec) decode(src []byte, v reflect.Value) error {
	s, _, _ := bytes.Cut(src, []byte{0})
	v.SetString(string(s))
	return nil
}

// timeCodec is a time.Time as int64 nanoseconds since the Unix epoch. The
// zero Time encodes as 0, and 0 decodes as the zero Time.
type timeCodec struct{ order binary.ByteOrder }

var (
	minUnixNano = time.Unix(0, math.MinInt64)
	maxUnixNano = time.Unix(0, math.MaxInt64)
)

func (timeCodec) size() int { return 8 }

func (c timeCodec) encode(dst []byte, v reflect.Value) error {
	t := v.Interface().(time.Time)
	if t.IsZero() {
		return nil
	}
	if t.Before(minUnixNano) || t.After(maxUnixNano) {
		return fmt.Errorf("%v is outside the int64 nanosecond range", t)
	}
	c.order.PutUint64(dst, uint64(t.UnixNano()))
	return nil
}

func (c timeCodec) decode(src []byte, v reflect.Value) error {
	ns := int64(c.order.Uint64(src))
	if ns == 0 {
		v.Set(reflect.Zero(v.Type()))
		return nil
	}
	v.Set(reflect.ValueOf(time.Unix(0, ns)))
	return nil
}

// customCodec is a type that implements BPFCodec, on its value or its
// pointer.
type customCodec struct {
	n   int
	typ reflect.Type
}

func (c customCodec) size() int { return c.n }

func (c customCodec) encode(dst []byte, v reflect.Value) error {
	bc := v.Addr().Interface().(BPFCodec)
	if got := bc.BPFSize(); got != c.n {
		return &LayoutError{Role: "BPFSize", Type: c.typ, Expected: c.n, Actual: got}
	}
	return bc.MarshalBPF(dst)
}

func (c customCodec) decode(src []byte, v reflect.Value) error {
	return v.Addr().Interface().(BPFCodec).UnmarshalBPF(src)
}
