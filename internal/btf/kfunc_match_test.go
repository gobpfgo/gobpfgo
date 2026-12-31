// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

package btf

import "testing"

// kfuncMatchSpec builds the types TestKfuncProtoMatch compares in one spec
// used as both local and target, and returns it with the ID of each type by
// name.
func kfuncMatchSpec(t *testing.T) (*Spec, map[string]uint32) {
	t.Helper()

	b := newSpecBuilder()
	ids := map[string]uint32{}
	ids["int"] = b.add(intType("int", 4, 1))
	ids["long"] = b.add(intType("long", 8, 0))
	// An integer whose encoding word carries a bit offset in the field the
	// kernel's BTF_INT_OFFSET reads, as a bitfield-like int does.
	ids["bitint"] = b.add(Type{Name: "bitint", Kind: KindInt, SizeOrType: 4, Int: &Int{Encoding: uint32(8) << 16}})
	ids["void_ret"] = b.add(protoType(0))
	ids["int_ret"] = b.add(protoType(ids["int"]))
	ids["one_param"] = b.add(protoType(0, Param{Type: ids["int"]}))
	ids["two_params"] = b.add(protoType(0, Param{Type: ids["int"]}, Param{Type: ids["int"]}))
	ids["s"] = b.add(structType(KindStruct, "s", 4, Member{Name: "x", Type: ids["int"]}))
	// Same essential name as s with different members and size: the match
	// compares neither.
	ids["s_v1"] = b.add(structType(KindStruct, "s___v1", 8, Member{Name: "y", Type: ids["long"]}))
	ids["t"] = b.add(structType(KindStruct, "t", 4, Member{Name: "x", Type: ids["int"]}))
	ids["fwd_s"] = b.add(fwdType("s___v2", false))
	ids["fwd_u"] = b.add(fwdType("u", true))
	ids["union_u"] = b.add(structType(KindUnion, "u", 4, Member{Name: "x", Type: ids["int"]}))
	ids["enum_e"] = b.add(enumType("e", Enum{Name: "A", Value: 1}))
	// An enum64 under another name: enums match whatever the names say.
	ids["enum64_other"] = b.add(Type{Kind: KindEnum64, Name: "totally_other", SizeOrType: 8, Enum64s: []Enum64{{Name: "A", Value: 1}}})
	ids["ptr_s"] = b.add(refType(KindPtr, "", ids["s"]))
	ids["ptr_s_v1"] = b.add(refType(KindPtr, "", ids["s_v1"]))
	ids["ptr_t"] = b.add(refType(KindPtr, "", ids["t"]))
	// Arrays of the same element with different lengths match: only the
	// element type is compared.
	ids["arr_s_2"] = b.add(arrayType(ids["s"], ids["int"], 2))
	ids["arr_s_8"] = b.add(arrayType(ids["s"], ids["int"], 8))
	ids["arr_t_2"] = b.add(arrayType(ids["t"], ids["int"], 2))
	ids["typedef_int"] = b.add(refType(KindTypedef, "int_t", ids["int"]))

	return b.spec(t), ids
}

func TestKfuncProtoMatch(t *testing.T) {
	s, ids := kfuncMatchSpec(t)

	tests := []struct {
		local  string
		target string
		want   bool
	}{
		{"void_ret", "void_ret", true},
		// The return kinds differ: int against void.
		{"void_ret", "int_ret", false},
		{"one_param", "two_params", false},
		// Structs and unions match on the essential name alone.
		{"s", "s_v1", true},
		{"s", "t", false},
		{"fwd_s", "s_v1", true},
		{"fwd_u", "union_u", true},
		// A forward struct is not a union however the names read.
		{"fwd_s", "union_u", false},
		// Enums of either width match whatever the names say.
		{"enum_e", "enum64_other", true},
		// Pointers and arrays recurse into what they hold.
		{"ptr_s", "ptr_s_v1", true},
		{"ptr_s", "ptr_t", false},
		{"arr_s_2", "arr_s_8", true},
		{"arr_s_2", "arr_t_2", false},
		// Modifiers and typedefs are skipped on both sides.
		{"typedef_int", "int", true},
		// Integers match when neither carries a bit offset, whatever their
		// size or signedness says.
		{"int", "long", true},
		{"int", "bitint", false},
	}

	for _, tt := range tests {
		if got := KfuncProtoMatch(s, ids[tt.local], s, ids[tt.target]); got != tt.want {
			t.Errorf("KfuncProtoMatch(%s, %s) = %v, want %v", tt.local, tt.target, got, tt.want)
		}
	}
}

// TestKfuncProtoMatchDepth pins the depth limit: a chain of pointers deeper
// than kfuncMatchMaxDepth does not match even when both sides are the same
// chain, and one within the limit does. The chain is matched against itself,
// so every rule passes until the steps run out. An ID that cannot be looked
// up does not match either.
func TestKfuncProtoMatchDepth(t *testing.T) {
	b := newSpecBuilder()

	leaf := b.add(intType("int", 4, 1))
	build := func(steps int) uint32 {
		id := leaf
		for range steps {
			id = b.add(refType(KindPtr, "", id))
		}

		return id
	}

	within := build(kfuncMatchMaxDepth - 1)
	over := build(kfuncMatchMaxDepth + 8)
	s := b.spec(t)

	if !KfuncProtoMatch(s, within, s, within) {
		t.Errorf("a chain of %d pointers did not match itself", kfuncMatchMaxDepth-1)
	}

	if KfuncProtoMatch(s, over, s, over) {
		t.Errorf("a chain of %d pointers matched itself past the depth limit", kfuncMatchMaxDepth+8)
	}

	if KfuncProtoMatch(s, 999999, s, leaf) {
		t.Error("an ID that cannot be looked up matched")
	}
}
