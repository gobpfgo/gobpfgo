// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

package btf

import "testing"

// TestEnumValue widens 32-bit enumerators by the enum's kind flag: an
// unsigned enum's value with bit 31 set keeps its 32 bits, a signed enum's
// is sign-extended, and a value without bit 31 is the same either way.
func TestEnumValue(t *testing.T) {
	for _, tc := range []struct {
		name   string
		signed bool
		value  int32
		want   uint64
	}{
		{"unsigned with bit 31", false, -0x80000000, 0x80000000},
		{"unsigned all ones", false, -1, 0xffffffff},
		{"signed with bit 31", true, -0x80000000, 0xffffffff80000000},
		{"signed minus one", true, -1, 0xffffffffffffffff},
		{"unsigned small", false, 7, 7},
		{"signed small", true, 7, 7},
	} {
		typ := &Type{Kind: KindEnum, KindFlag: tc.signed, Vlen: 1, SizeOrType: 4}
		if got := EnumValue(typ, Enum{Value: tc.value}); got != tc.want {
			t.Errorf("%s: %#x, want %#x", tc.name, got, tc.want)
		}
	}
}
