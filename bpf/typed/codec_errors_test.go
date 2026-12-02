// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package typed

import (
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

// zeroSize is a BPFCodec that claims no size, which the codec refuses.
type zeroSize struct{}

func (zeroSize) BPFSize() int              { return 0 }
func (zeroSize) MarshalBPF([]byte) error   { return nil }
func (zeroSize) UnmarshalBPF([]byte) error { return nil }

// typeErrorCase is a type NewCodec must refuse: the field the error names
// and a fragment of its reason.
type typeErrorCase struct {
	name   string
	build  func() error
	field  string
	reason string
}

// refuse returns a case that builds the codec of T.
func refuse[T any](name, field, reason string) typeErrorCase {
	return typeErrorCase{
		name:   name,
		build:  func() error { _, err := NewCodec[T](); return err },
		field:  field,
		reason: reason,
	}
}

func TestCodecRefusesTypes(t *testing.T) {
	cases := []typeErrorCase{
		refuse[*uint32]("pointer", "", "pointer"),
		refuse[map[uint32]uint32]("map", "", "is a map"),
		refuse[any]("interface", "", "interface"),
		refuse[int]("int", "", "platform's size"),
		refuse[uint]("uint", "", "platform's size"),
		refuse[uintptr]("uintptr", "", "platform's size"),
		refuse[float64]("float", "", "floating-point"),
		refuse[complex64]("complex", "", "not supported"),
		refuse[chan int]("chan", "", "not supported"),
		refuse[func()]("func", "", "not supported"),
		refuse[string]("bare string", "", "type=string,size=N"),
		refuse[[]byte]("bare byte slice", "", "type=bytes,size=N"),
		refuse[[]uint32]("other slice", "", "no fixed size"),
		refuse[zeroSize]("zero BPFSize", "", "positive, fixed size"),
		refuse[struct{ IP net.IP }]("untagged IP", "IP", "type=ip4 or type=ip6"),
		refuse[struct{ MAC net.HardwareAddr }]("untagged MAC", "MAC", "type=mac"),
		refuse[struct{ At time.Time }]("untagged time", "At", "type=time"),
		refuse[struct{ hidden uint32 }]("unexported", "hidden", "unexported"),
		refuse[struct{ _ [2]uint16 }]("blank non-byte", "_", "must be [N]byte"),
		refuse[struct{ Outer struct{ P *int } }]("nested pointer", "Outer.P", "pointer"),
		refuse[struct{ L [2]int }]("array of int", "L", "platform's size"),
		refuse[struct {
			S string `bpf:"type=string"`
		}]("string without size", "S", "needs size=N"),
		refuse[struct {
			B []byte `bpf:"type=bytes"`
		}]("bytes without size", "B", "needs size=N"),
		refuse[struct {
			N uint32 `bpf:"type=ip4"`
		}]("ip4 on an integer", "N", "needs a net.IP"),
		refuse[struct {
			S string `bpf:"type=bytes,size=4"`
		}]("bytes on a string", "S", "needs a []byte"),
		refuse[struct {
			N int64 `bpf:"type=time"`
		}]("time on an integer", "N", "needs a time.Time"),
		refuse[struct {
			N int64 `bpf:"type=duration"`
		}]("duration on int64", "N", "needs a time.Duration"),
		refuse[struct {
			B []byte `bpf:"type=string,size=4"`
		}]("string on bytes", "B", "needs a string"),
		refuse[struct {
			M net.HardwareAddr `bpf:"type=mac,size=7"`
		}]("mac size 7", "M", "size=6 or size=8"),
		refuse[struct {
			N uint32 `bpf:"size=4"`
		}]("size on an integer", "N", "size= needs type="),
		refuse[struct {
			IP net.IP `bpf:"type=ip4,size=4"`
		}]("size on ip4", "IP", "size= applies to"),
		refuse[struct {
			S string `bpf:"type=string,size=4,endian=be"`
		}]("endian on a string", "S", "endian= applies to"),
		refuse[struct {
			B bool `bpf:"endian=be"`
		}]("endian on bool", "B", "endian= applies to"),
		refuse[struct {
			In struct{ X uint8 } `bpf:"endian=be"`
		}]("endian on a struct", "In", "endian= applies to"),
		refuse[struct {
			N nibbles `bpf:"endian=be"`
		}]("endian on a BPFCodec", "N", "BPFCodec"),
		refuse[struct {
			N uint32 `bpf:"colour=red"`
		}]("unknown option", "N", "unknown tag option"),
		refuse[struct {
			N uint32 `bpf:"type=ipx"`
		}]("unknown type", "N", "unknown type=ipx"),
		refuse[struct {
			S string `bpf:"type=string,size=x"`
		}]("bad size", "S", "not a positive number"),
		refuse[struct {
			S string `bpf:"type=string,size=0"`
		}]("zero size", "S", "not a positive number"),
		refuse[struct {
			N uint32 `bpf:"endian=middle"`
		}]("bad endian", "N", "endian=middle"),
		refuse[struct {
			N uint32 `bpf:"volatile=yes"`
		}]("volatile with a value", "N", "takes no value"),
		refuse[struct {
			N uint32 `bpf:"name="`
		}]("empty name", "N", "needs a value"),
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.build()
			var typeErr *TypeError
			if !errors.As(err, &typeErr) {
				t.Fatalf("err = %v, want a *TypeError", err)
			}
			if typeErr.Field != tc.field {
				t.Errorf("Field = %q, want %q", typeErr.Field, tc.field)
			}
			if !strings.Contains(typeErr.Reason, tc.reason) {
				t.Errorf("Reason = %q, want it to contain %q", typeErr.Reason, tc.reason)
			}
		})
	}
}

func TestTypeErrorMessage(t *testing.T) {
	type flow struct{ Src net.IP }
	_, err := NewCodec[flow]()
	want := "typed: typed.flow field Src: a net.IP needs type=ip4 or type=ip6"
	if err == nil || err.Error() != want {
		t.Fatalf("err = %v, want %q", err, want)
	}
}
