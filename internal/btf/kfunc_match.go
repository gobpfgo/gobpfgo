// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/btf.c
// libbpf-commit: 1b5fe836003adb2e5dc649ba600f70523c551d42
// libbpf-symbols: btf_kfunc_proto_match, kfunc_type_match, kfunc_type_kind

package btf

// kfuncMatchMaxDepth is how many type steps a prototype comparison follows
// before it stops; upstream libbpf passes the same 32.
const kfuncMatchMaxDepth = 32

// KfuncProtoMatch reports whether two function prototypes can serve one
// kfunc: the loader resolves a .ksyms function extern over the kernel
// candidates of its name and keeps a candidate whose prototype matches. The
// check is stricter than TypesAreCompat about names, which structs, unions
// and forward declarations must have equal once their ___flavor suffixes are
// dropped, and it compares no struct members: two same-named composites match
// whatever they hold. Integers match when neither carries a bit offset; an
// enum matches any other enum of either width whatever the names say, and so
// do two void types. Pointers and arrays match when the types behind them do,
// and prototypes match parameter by parameter and then on their return type.
// Modifiers and typedefs are skipped on both sides. A broken ID or a chain
// deeper than kfuncMatchMaxDepth does not match: a caller skips such a
// candidate rather than failing on it.
func KfuncProtoMatch(local *Spec, localID uint32, target *Spec, targetID uint32) bool {
	return kfuncTypeMatch(local, localID, target, targetID, kfuncMatchMaxDepth)
}

// kfuncTypeMatch compares two types for a prototype match with the given
// number of depth steps left. An ID that cannot be looked up or steps that
// have run out do not match, which is how KfuncProtoMatch reports a chain it
// will not follow.
func kfuncTypeMatch(local *Spec, localID uint32, target *Spec, targetID uint32, depth int) bool {
	localType, _, err := local.skipModsTypedefs(localID)
	if err != nil {
		return false
	}

	targetType, _, err := target.skipModsTypedefs(targetID)
	if err != nil {
		return false
	}

	if depth <= 0 {
		return false
	}

	kind := kfuncKind(localType)
	if kind != kfuncKind(targetType) {
		return false
	}

	switch kind {
	case KindStruct, KindUnion:
		return essentialName(localType.Name) == essentialName(targetType.Name)
	case KindVoid, KindEnum:
		return true
	case KindInt:
		return intOffset(localType) == 0 && intOffset(targetType) == 0
	case KindPtr:
		return kfuncTypeMatch(local, localType.SizeOrType, target, targetType.SizeOrType, depth-1)
	case KindArray:
		if localType.Array == nil || targetType.Array == nil {
			return false
		}

		return kfuncTypeMatch(local, localType.Array.Type, target, targetType.Array.Type, depth-1)
	case KindFuncProto:
		if len(localType.Params) != len(targetType.Params) {
			return false
		}

		for i := range localType.Params {
			localParam, targetParam := localType.Params[i].Type, targetType.Params[i].Type
			if !kfuncTypeMatch(local, localParam, target, targetParam, depth-1) {
				return false
			}
		}

		// A prototype's own type field is its return type.
		return kfuncTypeMatch(local, localType.SizeOrType, target, targetType.SizeOrType, depth-1)
	default:
		return false
	}
}

// kfuncKind is the kind a prototype comparison uses: a forward declaration
// stands for the struct or union it declares, told apart by its flag bit, and
// an enum64 counts as an enum.
func kfuncKind(t *Type) Kind {
	if t.Kind == KindFwd {
		if t.KindFlag {
			return KindUnion
		}

		return KindStruct
	}

	if t.Kind == KindEnum64 {
		return KindEnum
	}

	return t.Kind
}
