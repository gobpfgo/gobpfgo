// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package sys

import (
	"encoding/binary"
	"errors"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"
)

// TestPerfEventAttrPadded checks the layout PerfEventOpen relies on: the Go
// attribute is perfEventAttrGoSize bytes, the padded type is
// PerfEventAttrSize bytes with the attribute at offset 0 and the pad right
// after it, and a zero value is PerfEventAttrSize zero bytes. The encoding
// reads every field, and its length equals the type size only when no
// alignment gap hides bytes between them.
func TestPerfEventAttrPadded(t *testing.T) {
	if got := reflect.TypeOf(unix.PerfEventAttr{}).Size(); got != perfEventAttrGoSize {
		t.Fatalf("sizeof(unix.PerfEventAttr) = %d, want %d", got, perfEventAttrGoSize)
	}

	typ := reflect.TypeOf(perfEventAttrPadded{})
	if typ.Size() != PerfEventAttrSize {
		t.Fatalf("sizeof(perfEventAttrPadded) = %d, want %d", typ.Size(), PerfEventAttrSize)
	}
	if typ.NumField() != 2 {
		t.Fatalf("perfEventAttrPadded has %d fields, want 2", typ.NumField())
	}
	attr := typ.Field(0)
	if !attr.Anonymous || attr.Type != reflect.TypeOf(unix.PerfEventAttr{}) || attr.Offset != 0 {
		t.Errorf("field 0 = %s %v at %d, want embedded unix.PerfEventAttr at 0", attr.Name, attr.Type, attr.Offset)
	}
	pad := typ.Field(1)
	if pad.Name != "pad" || pad.Offset != perfEventAttrGoSize || pad.Type.Size() != PerfEventAttrSize-perfEventAttrGoSize {
		t.Errorf("field 1 = %s %v at %d, want pad of %d bytes at %d", pad.Name, pad.Type, pad.Offset,
			PerfEventAttrSize-perfEventAttrGoSize, perfEventAttrGoSize)
	}

	var zero perfEventAttrPadded
	if padBytes := reflect.ValueOf(&zero).Elem().Field(1).Bytes(); !allZero(padBytes) {
		t.Errorf("zero value pad = %x, want zeros", padBytes)
	}
	encoded, err := binary.Append(nil, binary.NativeEndian, zero)
	if err != nil {
		t.Fatalf("encode zero value: %v", err)
	}
	if len(encoded) != PerfEventAttrSize || !allZero(encoded) {
		t.Errorf("zero value = %d bytes %x, want %d zero bytes", len(encoded), encoded, PerfEventAttrSize)
	}
}

// allZero reports whether every byte of b is zero.
func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// TestPerfEventOpenInvalid checks the attributes PerfEventOpen refuses
// before it calls the kernel.
func TestPerfEventOpenInvalid(t *testing.T) {
	if fd, err := PerfEventOpen(nil, 0, -1, -1, unix.PERF_FLAG_FD_CLOEXEC); fd != -1 || !errors.Is(err, unix.EINVAL) {
		t.Errorf("nil attr: %d, %v, want EINVAL", fd, err)
	}
	attr := unix.PerfEventAttr{Type: unix.PERF_TYPE_SOFTWARE, Size: PerfEventAttrSize + 8, Config: unix.PERF_COUNT_SW_DUMMY}
	if fd, err := PerfEventOpen(&attr, 0, -1, -1, unix.PERF_FLAG_FD_CLOEXEC); fd != -1 || !errors.Is(err, unix.EINVAL) {
		t.Errorf("size %d: %d, %v, want EINVAL", attr.Size, fd, err)
	}
}

// TestPerfEventOpenFullSize opens a dummy software event on the calling
// thread with the full PerfEventAttrSize, which a kernel whose struct is
// smaller accepts because the bytes past it are zero. The event counts user
// space only, which perf_event_paranoid 2 lets an unprivileged process
// open; a stricter setting or a sandbox skips the test.
func TestPerfEventOpenFullSize(t *testing.T) {
	attr := unix.PerfEventAttr{
		Type:   unix.PERF_TYPE_SOFTWARE,
		Size:   PerfEventAttrSize,
		Config: unix.PERF_COUNT_SW_DUMMY,
		Bits:   unix.PerfBitDisabled | unix.PerfBitExcludeKernel | unix.PerfBitExcludeHv,
	}
	want := attr
	fd, err := PerfEventOpen(&attr, 0, -1, -1, unix.PERF_FLAG_FD_CLOEXEC)
	if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.ENOSYS) {
		t.Skipf("perf_event_open not permitted: %v", err)
	}
	if err != nil {
		t.Fatalf("perf_event_open with size %d: %v", PerfEventAttrSize, err)
	}
	unix.Close(fd)
	if attr != want {
		t.Errorf("attr changed to %+v, want %+v", attr, want)
	}
}
