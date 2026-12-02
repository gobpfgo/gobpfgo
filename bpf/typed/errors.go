// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package typed

import (
	"errors"
	"fmt"
	"reflect"
)

var (
	// ErrLayout matches every *LayoutError with errors.Is.
	ErrLayout = errors.New("typed: layout mismatch")

	// ErrMapType is the error NewMap and NewPerCPUMap wrap for a map type
	// that has no key and value to type: ring buffers, perf event arrays,
	// arenas, struct_ops, queues, stacks and bloom filters.
	ErrMapType = errors.New("typed: map type has no key and value")

	// ErrPerCPU is the error NewMap wraps for a per-CPU map, whose
	// elements hold one value per possible CPU; use NewPerCPUMap.
	ErrPerCPU = errors.New("typed: per-CPU map, use PerCPUMap")

	// ErrNotPerCPU is the error NewPerCPUMap wraps for a map that is not
	// per-CPU; use NewMap.
	ErrNotPerCPU = errors.New("typed: not a per-CPU map, use Map")

	// ErrPossibleCPUs is the error PerCPUMap wraps when a slice of values
	// does not have one value per possible CPU.
	ErrPossibleCPUs = errors.New("typed: one value per possible CPU")

	// ErrMapChanged is the error Keys wraps when the walk returns more
	// keys than the map can hold, which happens only when another process
	// or a BPF program changes the map during the walk.
	ErrMapChanged = errors.New("typed: map changed during the key walk")
)

// LayoutError reports a size mismatch between a codec and the bytes it
// meets: a map's key or value size, a buffer passed to Marshal or
// Unmarshal, a record shorter than the type, or a BPFCodec whose BPFSize
// changed. errors.Is(err, ErrLayout) matches it.
type LayoutError struct {
	// Map is the map's name, empty outside a map.
	Map string
	// Role is what was measured: "key", "value", "buffer", "record" or
	// "BPFSize".
	Role string
	// Type is the Go type whose codec was used.
	Type reflect.Type
	// Expected is the size the map or the codec requires.
	Expected int
	// Actual is the size the codec computed or the length it was given.
	Actual int
}

func (e *LayoutError) Error() string {
	switch {
	case e.Map != "":
		return fmt.Sprintf("typed: map %q %s size is %d bytes, %v encodes %d",
			e.Map, e.Role, e.Expected, e.Type, e.Actual)
	case e.Role == "record":
		return fmt.Sprintf("typed: record of %d bytes is shorter than %v, %d bytes",
			e.Actual, e.Type, e.Expected)
	case e.Role == "BPFSize":
		return fmt.Sprintf("typed: %v.BPFSize returned %d, its codec has %d",
			e.Type, e.Actual, e.Expected)
	default:
		return fmt.Sprintf("typed: %v needs a %d-byte %s, got %d",
			e.Type, e.Expected, e.Role, e.Actual)
	}
}

// Is reports whether target is ErrLayout.
func (e *LayoutError) Is(target error) bool {
	return target == ErrLayout
}

// TypeError reports a Go type the codec cannot encode: an unsupported kind,
// a field without the tag its type needs, or a malformed tag.
type TypeError struct {
	// Type is the type passed to the codec.
	Type reflect.Type
	// Field is the dotted path of the offending field inside Type, empty
	// when Type itself is the problem.
	Field string
	// Reason says what is wrong and, where it helps, what to use instead.
	Reason string
}

func (e *TypeError) Error() string {
	if e.Field == "" {
		return fmt.Sprintf("typed: %v: %s", e.Type, e.Reason)
	}
	return fmt.Sprintf("typed: %v field %s: %s", e.Type, e.Field, e.Reason)
}
