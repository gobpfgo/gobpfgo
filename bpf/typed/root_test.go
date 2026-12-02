// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package typed

import (
	"errors"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/gobpfgo/gobpfgo/bpf"
	"github.com/gobpfgo/gobpfgo/libbpf"
)

const (
	progsDir      = "../../testdata/progs"
	kprobeObject  = progsDir + "/kprobe.bpf.o"
	ringbufObject = progsDir + "/ringbuf.bpf.o"
	perfbufObject = progsDir + "/perfbuf.bpf.o"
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

// taskComm is ringbuf.bpf.c's target_comm, a char[TASK_COMM_LEN].
type taskComm struct {
	Name string `bpf:"type=string,size=16"`
}

// processComm returns the name the kernel gives this process's threads.
func processComm(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("/proc/self/comm")
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSuffix(string(data), "\n")
}

// attachOpenKprobe attaches the object's program to do_sys_openat2 until the
// end of the test. It skips when the kernel refuses the kprobe with EPERM or
// EACCES.
func attachOpenKprobe(t *testing.T, obj *bpf.Object, program string) {
	t.Helper()
	link, err := obj.Program(program).AttachKprobe(false, "do_sys_openat2")
	if err != nil {
		skipIfNotPermitted(t, "kprobe attach", err)
		t.Fatalf("AttachKprobe %s: %v", program, err)
	}
	t.Cleanup(func() { link.Destroy() })
}

// TestRingBufferKernel reads ringbuf.bpf.o's events ring through a typed
// RingBuffer[uint32]: target_comm is set through a typed Map over .data to
// this process's name, and an open must deliver the program's 0x12345678.
// It needs root and skips when the kernel refuses bpf() or the kprobe with
// EPERM or EACCES.
func TestRingBufferKernel(t *testing.T) {
	obj := loadObject(t, ringbufObject)
	data, err := NewMap[uint32, taskComm](obj.Map(".data"))
	if err != nil {
		t.Fatalf("NewMap .data: %v", err)
	}
	if err := data.Update(0, taskComm{Name: processComm(t)}, libbpf.BPF_ANY); err != nil {
		t.Fatalf("set target_comm: %v", err)
	}

	ring, err := NewRingBuffer[uint32](obj.Map("events"), nil, &RingBufferOpts{Buffer: 16})
	if err != nil {
		t.Fatalf("NewRingBuffer: %v", err)
	}
	defer ring.Close()
	attachOpenKprobe(t, obj, "handle_ringbuf")

	triggerOpen(t)
	if got := receive(t, ring.Events()); got != 0x12345678 {
		t.Fatalf("record = %#x, want 0x12345678", got)
	}
	ring.Close()
	waitClosed(t, ring.Events())
	if ring.Err() != nil || ring.DecodeErrors() != 0 {
		t.Fatalf("Err %v, DecodeErrors %d after Close; want nil and 0", ring.Err(), ring.DecodeErrors())
	}
}

// TestPerfBufferKernel reads perfbuf.bpf.o's events array through a typed
// PerfBuffer[uint32]. The program writes 0x12345678 for every open on the
// system, padded by the kernel to 8 bytes, so the first event carries it
// and a CPU. It needs root and skips when the kernel refuses bpf() or the
// kprobe with EPERM or EACCES.
func TestPerfBufferKernel(t *testing.T) {
	obj := loadObject(t, perfbufObject)
	perf, err := NewPerfBuffer[uint32](obj.Map("events"), nil, &PerfBufferOpts{Buffer: 64, PageCnt: 1})
	if err != nil {
		t.Fatalf("NewPerfBuffer: %v", err)
	}
	defer perf.Close()
	attachOpenKprobe(t, obj, "handle_perfbuf")

	triggerOpen(t)
	event := receive(t, perf.Events())
	if event.Data != 0x12345678 || event.CPU < 0 {
		t.Fatalf("event = %+v, want 0x12345678 from a CPU", event)
	}
	if perf.DecodeErrors() != 0 {
		t.Fatalf("DecodeErrors = %d, want 0", perf.DecodeErrors())
	}
}
