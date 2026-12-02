// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package typed

import (
	"encoding/binary"
	"fmt"
	"net"
	"reflect"
	"strings"
	"time"
)

var (
	bpfCodecType = reflect.TypeFor[BPFCodec]()
	ipType       = reflect.TypeFor[net.IP]()
	macType      = reflect.TypeFor[net.HardwareAddr]()
	timeType     = reflect.TypeFor[time.Time]()
	durationType = reflect.TypeFor[time.Duration]()
	byteType     = reflect.TypeFor[byte]()
)

// builder builds the codec of one root type and tracks the field path an
// error names.
type builder struct {
	root reflect.Type
	path []string
}

// fail returns a *TypeError for the current field.
func (b *builder) fail(format string, args ...any) error {
	return &TypeError{Type: b.root, Field: strings.Join(b.path, "."), Reason: fmt.Sprintf(format, args...)}
}

// codecFor returns the codec of a field of type t with tag.
func (b *builder) codecFor(t reflect.Type, tag fieldTag) (fieldCodec, error) {
	if tag.kind != "" {
		return b.taggedCodec(t, tag)
	}
	if tag.size != 0 {
		return nil, b.fail("size= needs type=string, type=bytes or type=mac")
	}
	return b.plainCodec(t, tag.order)
}

// plainCodec returns the codec of a type that needs no type= option. order
// is nil for the native byte order.
func (b *builder) plainCodec(t reflect.Type, order binary.ByteOrder) (fieldCodec, error) {
	if reflect.PointerTo(t).Implements(bpfCodecType) {
		if order != nil {
			return nil, b.fail("endian= does not apply to a BPFCodec")
		}
		return b.customCodec(t)
	}
	switch t {
	case ipType:
		return nil, b.fail("a net.IP needs type=ip4 or type=ip6")
	case macType:
		return nil, b.fail("a net.HardwareAddr needs type=mac")
	case timeType:
		return nil, b.fail("a time.Time needs type=time")
	}
	switch t.Kind() {
	case reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return intCodec{n: int(t.Size()), order: orNative(order), signed: true}, nil
	case reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return intCodec{n: int(t.Size()), order: orNative(order)}, nil
	case reflect.Array:
		return b.arrayCodec(t, order)
	case reflect.Bool, reflect.Struct:
		if order != nil {
			return nil, b.fail("endian= applies to integers, time and duration, not %v", t)
		}
		if t.Kind() == reflect.Bool {
			return boolCodec{}, nil
		}
		return b.structCodec(t)
	}
	return nil, b.unsupported(t)
}

// unsupported returns the error for a type no codec takes, with what to
// use instead.
func (b *builder) unsupported(t reflect.Type) error {
	switch t.Kind() {
	case reflect.Int, reflect.Uint, reflect.Uintptr:
		return b.fail("%v has the platform's size; use a sized integer such as int32 or uint64", t)
	case reflect.String:
		return b.fail("a string needs type=string,size=N")
	case reflect.Slice:
		if t.Elem().Kind() == reflect.Uint8 {
			return b.fail("a byte slice needs type=bytes,size=N")
		}
		return b.fail("%v has no fixed size; use an array", t)
	case reflect.Pointer:
		return b.fail("%v is a pointer; the codec encodes values only", t)
	case reflect.Map:
		return b.fail("%v is a map; the codec encodes values only", t)
	case reflect.Interface:
		return b.fail("%v is an interface; the codec needs a concrete type", t)
	case reflect.Float32, reflect.Float64:
		return b.fail("%v is a floating-point type; implement BPFCodec to encode one", t)
	}
	return b.fail("%v is not supported", t)
}

// taggedCodec returns the codec a type= option selects, after checking the
// option against the field's Go type.
func (b *builder) taggedCodec(t reflect.Type, tag fieldTag) (fieldCodec, error) {
	if tag.order != nil && tag.kind != "time" && tag.kind != "duration" {
		return nil, b.fail("endian= applies to integers, time and duration, not type=%s", tag.kind)
	}
	if tag.size != 0 && tag.kind != "string" && tag.kind != "bytes" && tag.kind != "mac" {
		return nil, b.fail("size= applies to type=string, type=bytes and type=mac, not type=%s", tag.kind)
	}
	switch tag.kind {
	case "ip4", "ip6":
		if t != ipType {
			return nil, b.fail("type=%s needs a net.IP, not %v", tag.kind, t)
		}
		if tag.kind == "ip4" {
			return ipCodec{n: net.IPv4len}, nil
		}
		return ipCodec{n: net.IPv6len}, nil
	case "mac":
		if t != macType {
			return nil, b.fail("type=mac needs a net.HardwareAddr, not %v", t)
		}
		switch tag.size {
		case 0, 6:
			return sliceCodec{n: 6, kind: "MAC address"}, nil
		case 8:
			return sliceCodec{n: 8, kind: "MAC address"}, nil
		}
		return nil, b.fail("type=mac takes size=6 or size=8, not size=%d", tag.size)
	case "string":
		if t.Kind() != reflect.String {
			return nil, b.fail("type=string needs a string, not %v", t)
		}
		if tag.size == 0 {
			return nil, b.fail("type=string needs size=N, the C array's length")
		}
		return stringCodec{n: tag.size}, nil
	case "bytes":
		if t.Kind() != reflect.Slice || t.Elem().Kind() != reflect.Uint8 {
			return nil, b.fail("type=bytes needs a []byte, not %v", t)
		}
		if tag.size == 0 {
			return nil, b.fail("type=bytes needs size=N, the C array's length")
		}
		return sliceCodec{n: tag.size, kind: "byte slice"}, nil
	case "time":
		if t != timeType {
			return nil, b.fail("type=time needs a time.Time, not %v", t)
		}
		return timeCodec{order: orNative(tag.order)}, nil
	default: // duration
		if t != durationType {
			return nil, b.fail("type=duration needs a time.Duration, not %v", t)
		}
		return intCodec{n: 8, order: orNative(tag.order), signed: true}, nil
	}
}

// arrayCodec returns the codec of an array type; order applies to integer
// elements.
func (b *builder) arrayCodec(t reflect.Type, order binary.ByteOrder) (fieldCodec, error) {
	if t.Elem() == byteType {
		return byteArrayCodec{n: t.Len()}, nil
	}
	elem, err := b.plainCodec(t.Elem(), order)
	if err != nil {
		return nil, err
	}
	return arrayCodec{elem: elem, n: t.Len()}, nil
}

// structCodec returns the codec of a struct type, its fields packed in
// declaration order.
func (b *builder) structCodec(t reflect.Type) (*structCodec, error) {
	sc := &structCodec{}
	for i := range t.NumField() {
		f, err := b.structField(t.Field(i))
		if err != nil {
			return nil, err
		}
		f.index, f.offset = i, sc.n
		sc.n += f.size()
		sc.fields = append(sc.fields, f)
	}
	return sc, nil
}

// structField returns one field of a struct codec, without its index and
// offset. A blank field is padding; every other field must be exported.
func (b *builder) structField(f reflect.StructField) (structField, error) {
	b.path = append(b.path, f.Name)
	defer func() { b.path = b.path[:len(b.path)-1] }()

	if f.Name == "_" {
		if f.Type.Kind() != reflect.Array || f.Type.Elem() != byteType {
			return structField{}, b.fail("a blank field is padding and must be [N]byte, not %v", f.Type)
		}
		return structField{goName: "_", padding: f.Type.Len()}, nil
	}
	if !f.IsExported() {
		return structField{}, b.fail("unexported; export it, or name it _ to make it padding")
	}
	tag, err := parseTag(f.Tag.Get(tagKey))
	if err != nil {
		return structField{}, b.fail("%v", err)
	}
	codec, err := b.codecFor(f.Type, tag)
	if err != nil {
		return structField{}, err
	}
	name := tag.name
	if name == "" {
		name = cName(f.Name)
	}
	return structField{goName: f.Name, cName: name, codec: codec, volatile: tag.volatile}, nil
}

// customCodec returns the codec of a BPFCodec type, sized by the BPFSize of
// its zero value.
func (b *builder) customCodec(t reflect.Type) (fieldCodec, error) {
	n := reflect.New(t).Interface().(BPFCodec).BPFSize()
	if n <= 0 {
		return nil, b.fail("%v.BPFSize returned %d; a BPFCodec needs a positive, fixed size", t, n)
	}
	return customCodec{n: n, typ: t}, nil
}

// orNative returns order, or the native byte order when order is nil.
func orNative(order binary.ByteOrder) binary.ByteOrder {
	if order == nil {
		return binary.NativeEndian
	}
	return order
}
