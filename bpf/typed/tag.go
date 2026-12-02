// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package typed

import (
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
)

// tagKey is the struct tag key the codec reads.
const tagKey = "bpf"

// fieldTag is a parsed `bpf:"..."` struct tag.
type fieldTag struct {
	// name is the C member name, from name=; empty when the tag has none.
	name string
	// kind is the value of type=: ip4, ip6, mac, string, bytes, time or
	// duration; empty when the tag has none.
	kind string
	// size is the value of size=, 0 when the tag has none.
	size int
	// order is the byte order from endian=, nil for the native order.
	order binary.ByteOrder
	// volatile is set by the volatile option.
	volatile bool
}

// parseTag parses the comma-separated options of a bpf struct tag.
func parseTag(tag string) (fieldTag, error) {
	var t fieldTag
	if tag == "" {
		return t, nil
	}
	for opt := range strings.SplitSeq(tag, ",") {
		key, value, hasValue := strings.Cut(strings.TrimSpace(opt), "=")
		if err := t.set(key, value, hasValue); err != nil {
			return fieldTag{}, err
		}
	}
	return t, nil
}

// set applies one tag option.
func (t *fieldTag) set(key, value string, hasValue bool) error {
	if key == "volatile" {
		if hasValue {
			return fmt.Errorf("tag option volatile takes no value")
		}
		t.volatile = true
		return nil
	}
	if !hasValue || value == "" {
		return fmt.Errorf("tag option %q needs a value", key)
	}
	switch key {
	case "name":
		t.name = value
	case "type":
		switch value {
		case "ip4", "ip6", "mac", "string", "bytes", "time", "duration":
			t.kind = value
		default:
			return fmt.Errorf("unknown type=%s; want ip4, ip6, mac, string, bytes, time or duration", value)
		}
	case "size":
		n, err := strconv.Atoi(value)
		if err != nil || n <= 0 {
			return fmt.Errorf("size=%s is not a positive number", value)
		}
		t.size = n
	case "endian":
		switch value {
		case "be":
			t.order = binary.BigEndian
		case "le":
			t.order = binary.LittleEndian
		default:
			return fmt.Errorf("endian=%s; want be or le", value)
		}
	default:
		return fmt.Errorf("unknown tag option %q; want name, type, size, endian or volatile", key)
	}
	return nil
}

// cName returns the default C member name of a Go field: the name in lower
// case with its underscores removed, so SrcAddr and Src_Addr both give
// srcaddr.
func cName(goName string) string {
	return strings.ToLower(strings.ReplaceAll(goName, "_", ""))
}
