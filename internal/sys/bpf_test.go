// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package sys

import (
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

// TestMapElemArgs checks the argument errors the map element calls return
// before any syscall: a negative descriptor, and an empty buffer the kernel
// would write to. An empty key is not an error; it passes a NULL key.
func TestMapElemArgs(t *testing.T) {
	key, value := make([]byte, 4), make([]byte, 8)

	for _, tc := range []struct {
		name string
		call func() error
	}{
		{"lookup without fd", func() error { return MapLookupElem(-1, key, value, 0) }},
		{"lookup without value", func() error { return MapLookupElem(0, key, nil, 0) }},
		{"update without fd", func() error { return MapUpdateElem(-1, key, value, 0) }},
		{"update without value", func() error { return MapUpdateElem(0, key, nil, 0) }},
		{"delete without fd", func() error { return MapDeleteElem(-1, key, 0) }},
		{"lookup and delete without fd", func() error { return MapLookupAndDeleteElem(-1, key, value, 0) }},
		{"lookup and delete without value", func() error { return MapLookupAndDeleteElem(0, nil, nil, 0) }},
		{"next key without fd", func() error { return MapGetNextKey(-1, nil, key) }},
		{"next key without buffer", func() error { return MapGetNextKey(0, key, nil) }},
	} {
		if err := tc.call(); !errors.Is(err, unix.EINVAL) {
			t.Errorf("%s: got %v, want EINVAL", tc.name, err)
		}
	}
}

// TestMapElemAllocs requires the map element calls to allocate at most the
// attribute buffer on a call that reaches the kernel. The descriptor is
// /dev/null's, which the kernel refuses as a map, so the test needs no
// privileges; the errno differs with the kernel and its unprivileged BPF
// setting.
func TestMapElemAllocs(t *testing.T) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fd := int(f.Fd())
	key, value := make([]byte, 4), make([]byte, 8)

	for _, tc := range []struct {
		name string
		call func() error
	}{
		{"lookup", func() error { return MapLookupElem(fd, key, value, 0) }},
		{"update", func() error { return MapUpdateElem(fd, key, value, 0) }},
		{"delete", func() error { return MapDeleteElem(fd, key, 0) }},
		{"lookup and delete", func() error { return MapLookupAndDeleteElem(fd, key, value, 0) }},
		{"next key", func() error { return MapGetNextKey(fd, key, value[:4]) }},
	} {
		var err error
		allocs := testing.AllocsPerRun(100, func() { err = tc.call() })
		if err == nil {
			t.Errorf("%s on %s succeeded", tc.name, os.DevNull)
		}
		if allocs > 1 {
			t.Errorf("%s allocates %v times per call, want at most 1", tc.name, allocs)
		}
	}
}
