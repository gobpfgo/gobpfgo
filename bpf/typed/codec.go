// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package typed

import (
	"fmt"
	"reflect"
)

// BPFCodec is the escape hatch for a type the built-in codecs cannot
// describe: a union, a bitfield, a float, or any custom wire form. A type
// implements it on its value or its pointer; the codec calls it through a
// pointer.
type BPFCodec interface {
	// BPFSize returns the encoded size in bytes. It must be positive and
	// the same for every value of the type; the codec reads it once from
	// the zero value and checks it again before each encode.
	BPFSize() int
	// MarshalBPF writes the value into dst, which is BPFSize bytes and
	// zeroed.
	MarshalBPF(dst []byte) error
	// UnmarshalBPF reads the value from src, which is BPFSize bytes.
	UnmarshalBPF(src []byte) error
}

// Codec encodes values of T to the bytes of a BPF key, value or record and
// back.
//
// The layout is packed and positional: struct fields are written in
// declaration order with no implicit padding, so a Go struct matches a C
// struct when its fields have the same sizes in the same order. Add the C
// compiler's padding as a blank field, `_ [N]byte`, which encodes as zeros
// and is skipped on decode. The package documentation lists the field types
// and the bpf struct tag.
//
// A Codec is immutable and safe for concurrent use.
type Codec[T any] struct {
	typ    reflect.Type
	root   fieldCodec
	fields []structField
}

// Field describes one top-level field of a struct codec.
type Field struct {
	// Name is the Go field name, "_" for padding.
	Name string
	// CName is the C member name: the tag's name=, or the Go name in
	// lower case without underscores. It is empty for padding.
	CName string
	// Offset is the field's byte offset in the encoding.
	Offset int
	// Size is the field's encoded size in bytes.
	Size int
	// Volatile reports the volatile tag option.
	Volatile bool
}

// NewCodec builds the codec of T. It returns a *TypeError when T, or a field
// inside it, has no encoding: a pointer, map, interface, slice, platform-sized
// integer or float, a string, []byte or net.IP without the tag it needs, an
// unexported field that is not blank padding, or a malformed tag.
func NewCodec[T any]() (*Codec[T], error) {
	t := reflect.TypeFor[T]()
	b := &builder{root: t}
	root, err := b.plainCodec(t, nil)
	if err != nil {
		return nil, err
	}
	c := &Codec[T]{typ: t, root: root}
	if sc, ok := root.(*structCodec); ok {
		c.fields = sc.fields
	}
	return c, nil
}

// Size returns the encoded size of T in bytes.
func (c *Codec[T]) Size() int {
	return c.root.size()
}

// Fields returns the layout of T's top-level fields, padding included, or
// nil when T is not a struct or implements BPFCodec.
func (c *Codec[T]) Fields() []Field {
	if c.fields == nil {
		return nil
	}
	fields := make([]Field, len(c.fields))
	for i, f := range c.fields {
		fields[i] = Field{Name: f.goName, CName: f.cName, Offset: f.offset, Size: f.size(), Volatile: f.volatile}
	}
	return fields
}

// Marshal encodes *v into dst, which must be Size bytes; otherwise it
// returns a *LayoutError. It zeroes dst first, so padding and the unused
// bytes of strings and slices are zero. It returns an error naming the
// field for a value that does not fit, such as an IPv6 address in a
// type=ip4 field or a slice longer than its size.
func (c *Codec[T]) Marshal(dst []byte, v *T) error {
	if err := c.check(len(dst), v); err != nil {
		return err
	}
	clear(dst)
	if err := c.root.encode(dst, reflect.ValueOf(v).Elem()); err != nil {
		return fmt.Errorf("typed: encode %v: %w", c.typ, err)
	}
	return nil
}

// Unmarshal decodes src, which must be Size bytes, into *v; otherwise it
// returns a *LayoutError. Every field but padding is overwritten. Slices
// and strings are fresh copies that do not alias src.
func (c *Codec[T]) Unmarshal(src []byte, v *T) error {
	if err := c.check(len(src), v); err != nil {
		return err
	}
	if err := c.root.decode(src, reflect.ValueOf(v).Elem()); err != nil {
		return fmt.Errorf("typed: decode %v: %w", c.typ, err)
	}
	return nil
}

// MergeVolatile copies the top-level fields tagged volatile from *src to
// *dst and leaves the others. A field is copied by assignment, so a slice
// field shares its backing array with src. A nested struct field tagged
// volatile is copied whole; volatile tags inside a nested struct are not
// read, since the parent field decides. It does nothing when either pointer
// is nil or T has no volatile field.
func (c *Codec[T]) MergeVolatile(dst, src *T) {
	if dst == nil || src == nil {
		return
	}
	d, s := reflect.ValueOf(dst).Elem(), reflect.ValueOf(src).Elem()
	for _, f := range c.fields {
		if f.volatile {
			d.Field(f.index).Set(s.Field(f.index))
		}
	}
}

// DecodeVolatile decodes only the top-level fields tagged volatile from src,
// which must be Size bytes, into *dst, and leaves the other fields of *dst
// as they are. Nested volatile tags follow MergeVolatile.
func (c *Codec[T]) DecodeVolatile(src []byte, dst *T) error {
	if err := c.check(len(src), dst); err != nil {
		return err
	}
	d := reflect.ValueOf(dst).Elem()
	for _, f := range c.fields {
		if !f.volatile {
			continue
		}
		if err := f.codec.decode(src[f.offset:f.offset+f.size()], d.Field(f.index)); err != nil {
			return fmt.Errorf("typed: decode %v: %w", c.typ, inField(f.goName, err))
		}
	}
	return nil
}

// check refuses a buffer of the wrong length and a nil value.
func (c *Codec[T]) check(n int, v *T) error {
	if n != c.Size() {
		return &LayoutError{Role: "buffer", Type: c.typ, Expected: c.Size(), Actual: n}
	}
	if v == nil {
		return fmt.Errorf("typed: nil *%v", c.typ)
	}
	return nil
}

// fieldError names the field, by its dotted Go path, whose value failed to
// encode or decode.
type fieldError struct {
	path string
	err  error
}

func (e *fieldError) Error() string { return e.path + ": " + e.err.Error() }

func (e *fieldError) Unwrap() error { return e.err }

// inField puts name in front of the path of err.
func inField(name string, err error) error {
	if fe, ok := err.(*fieldError); ok {
		return &fieldError{path: name + "." + fe.path, err: fe.err}
	}
	return &fieldError{path: name, err: err}
}
