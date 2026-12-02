// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package typed

import (
	"errors"
	"os"
	"slices"
	"syscall"
	"testing"

	"github.com/gobpfgo/gobpfgo/bpf"
	"github.com/gobpfgo/gobpfgo/libbpf"
)

const (
	progsDir     = "../../testdata/progs"
	kprobeObject = progsDir + "/kprobe.bpf.o"
)

// skipIfNotPermitted skips the test when err is EPERM or EACCES.
func skipIfNotPermitted(t *testing.T, what string, err error) {
	t.Helper()
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		t.Skipf("%s not permitted: %v", what, err)
	}
}

// loadObject opens and loads path and closes it at the end of the test. It
// skips when the kernel refuses the load with EPERM or EACCES.
func loadObject(t *testing.T, path string) *bpf.Object {
	t.Helper()
	obj, err := bpf.OpenFile(path, nil)
	if err != nil {
		t.Fatalf("OpenFile %s: %v", path, err)
	}
	t.Cleanup(func() { obj.Close() })
	if err := obj.Load(); err != nil {
		skipIfNotPermitted(t, "bpf()", err)
		t.Fatalf("Load %s: %v", path, err)
	}
	return obj
}

// triggerOpen opens and closes /dev/null, which reaches do_sys_openat2.
func triggerOpen(t *testing.T) {
	t.Helper()
	f, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
}

// TestMapKernelCounts reads kprobe.bpf.o's counts, an array of one __u64 at
// key 0, through a typed Map: the size check against the kernel map, a
// lookup after the kprobe counted an open, an update, the key walk, and the
// errors the kernel returns unchanged. It needs root and skips when the
// kernel refuses bpf() or the kprobe with EPERM or EACCES.
func TestMapKernelCounts(t *testing.T) {
	obj := loadObject(t, kprobeObject)
	counts := obj.Map("counts")

	if _, err := NewMap[uint32, uint32](counts); !errors.Is(err, ErrLayout) {
		t.Fatalf("NewMap with a 4-byte value: err = %v, want ErrLayout", err)
	}
	m, err := NewMap[uint32, uint64](counts)
	if err != nil {
		t.Fatalf("NewMap: %v", err)
	}

	link, err := obj.Program("handle_open").AttachKprobe(false, "do_sys_openat2")
	if err != nil {
		skipIfNotPermitted(t, "kprobe attach", err)
		t.Fatalf("AttachKprobe: %v", err)
	}
	defer link.Destroy()
	triggerOpen(t)
	if n, err := m.Lookup(0); err != nil || n == 0 {
		t.Fatalf("Lookup(0) = %d, %v; want a count", n, err)
	}
	link.Destroy()

	if err := m.Update(0, 41, libbpf.BPF_ANY); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if n, err := m.Lookup(0); err != nil || n != 41 {
		t.Fatalf("Lookup(0) after Update = %d, %v; want 41", n, err)
	}
	if keys, err := m.Keys(); err != nil || !slices.Equal(keys, []uint32{0}) {
		t.Fatalf("Keys = %v, %v; want [0]", keys, err)
	}

	// An array has no key 1 and cannot delete; both are the kernel's errno.
	var core *libbpf.Error
	if _, err := m.Lookup(1); !errors.As(err, &core) || !errors.Is(err, syscall.ENOENT) {
		t.Fatalf("Lookup(1) = %v, want the core ENOENT", err)
	}
	if err := m.Delete(0, 0); !errors.As(err, &core) || !errors.Is(err, syscall.EINVAL) {
		t.Fatalf("Delete(0) = %v, want the core EINVAL", err)
	}

	obj.Close()
	if _, err := m.Lookup(0); !errors.Is(err, bpf.ErrClosed) {
		t.Fatalf("Lookup after Close = %v, want bpf.ErrClosed", err)
	}
}
