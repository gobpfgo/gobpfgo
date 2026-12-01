// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package sys

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/sys/unix"
)

// memcgAccountKernel is Linux 5.11, the first kernel that charges BPF memory
// to the memory cgroup and has bpf_ktime_get_coarse_ns.
var memcgAccountKernel = [2]int{5, 11}

// TestMemcgProbeAttr requires the memory accounting probe to send a socket
// filter of two instructions, a call of bpf_ktime_get_coarse_ns and an
// exit, with the GPL license and no other field set, in an attribute that
// ends with prog_token_fd. prog_token_fd is the field right before
// fd_array_cnt, so it ends where the layout fixture puts fd_array_cnt.
func TestMemcgProbeAttr(t *testing.T) {
	insns, license := memcgProbeProgram()
	wantInsns := make([]byte, 16)
	wantInsns[0] = 0x85
	binary.NativeEndian.PutUint32(wantInsns[4:], 160)
	wantInsns[8] = 0x95
	if !bytes.Equal(insns, wantInsns) {
		t.Errorf("probe instructions = %x, want %x", insns, wantInsns)
	}
	if string(license) != "GPL\x00" {
		t.Errorf("probe license = %q, want \"GPL\\x00\"", license)
	}

	f := loadLayoutFixture(t)
	if end := fixtureOffset(t, f.ProgLoad, "fd_array_cnt"); memcgProbeAttrSize != end {
		t.Fatalf("probe attribute size = %d, prog_token_fd ends at %d", memcgProbeAttrSize, end)
	}
	got := memcgProbeAttr(insns, license)
	want := fixtureBytes(t, f.ProgLoad, map[string]uint64{
		"prog_type": 1,
		"insn_cnt":  2,
		"insns":     uint64(addr(insns)),
		"license":   uint64(addr(license)),
	})[:memcgProbeAttrSize]
	if !bytes.Equal(got, want) {
		t.Errorf("probe attribute:\n got %x\nwant %x", got, want)
	}
}

// fixtureOffset returns the offset of the field name in block.
func fixtureOffset(t *testing.T, block fixtureBlock, name string) int {
	t.Helper()

	for _, field := range block.Fields {
		if field.Name == name {
			return field.Offset
		}
	}
	t.Fatalf("the fixture has no field %s", name)
	return 0
}

// TestProbeMemcgAccount runs the memory accounting probe as root: it must
// report the accounting from Linux 5.11 and not before.
func TestProbeMemcgAccount(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	want := kernelAtLeast(t, memcgAccountKernel)
	if got := probeMemcgAccount(); got != want {
		t.Errorf("probeMemcgAccount() = %v on %s, want %v", got, kernelReleaseString(t), want)
	}
}

// kernelReleaseString returns the running kernel's release.
func kernelReleaseString(t *testing.T) string {
	t.Helper()

	data, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(data))
}

// kernelAtLeast reports whether the running kernel's major and minor
// version are at least version's.
func kernelAtLeast(t *testing.T, version [2]int) bool {
	t.Helper()

	var major, minor int
	release := kernelReleaseString(t)
	if _, err := fmt.Sscanf(release, "%d.%d", &major, &minor); err != nil {
		t.Fatalf("parse kernel release %q: %v", release, err)
	}
	return major > version[0] || major == version[0] && minor >= version[1]
}

// countingProbe returns a memory accounting probe that answers memcg and
// counts its calls in calls.
func countingProbe(memcg bool, calls *atomic.Int32) func() bool {
	return func() bool {
		calls.Add(1)
		return memcg
	}
}

// memlockLimit returns the process's RLIMIT_MEMLOCK.
func memlockLimit(t *testing.T) unix.Rlimit {
	t.Helper()

	var rlim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &rlim); err != nil {
		t.Fatal(err)
	}
	return rlim
}

// requireMemlockLimit fails the test when RLIMIT_MEMLOCK is not want.
func requireMemlockLimit(t *testing.T, want unix.Rlimit) {
	t.Helper()

	if got := memlockLimit(t); got != want {
		t.Errorf("RLIMIT_MEMLOCK = %+v, want %+v", got, want)
	}
}

// TestMemlockBumpMemcg runs the bump on a kernel with memory cgroup
// accounting: the probe runs once, the limit is not touched however often
// the bump runs, and the value can still be changed.
func TestMemlockBumpMemcg(t *testing.T) {
	var calls atomic.Int32
	m := memlockState{rlim: unix.RLIM_INFINITY, probe: countingProbe(true, &calls)}
	before := memlockLimit(t)

	for range 3 {
		if err := m.bump(); err != nil {
			t.Fatalf("bump: %v", err)
		}
	}
	if n := calls.Load(); n != 1 {
		t.Errorf("probe ran %d times, want 1", n)
	}
	requireMemlockLimit(t, before)
	if err := m.setRlim(1 << 20); err != nil {
		t.Errorf("setRlim after the bump: %v, want nil", err)
	}
}

// TestMemlockBumpTurnedOff runs the bump with the value 0 on a kernel
// without memory cgroup accounting: the limit is not touched, the bump does
// not run again, and the value can no longer be changed.
func TestMemlockBumpTurnedOff(t *testing.T) {
	var calls atomic.Int32
	m := memlockState{rlim: unix.RLIM_INFINITY, probe: countingProbe(false, &calls)}
	before := memlockLimit(t)

	if err := m.setRlim(0); err != nil {
		t.Fatalf("setRlim(0): %v", err)
	}
	for range 2 {
		if err := m.bump(); err != nil {
			t.Fatalf("bump: %v", err)
		}
	}
	if n := calls.Load(); n != 1 {
		t.Errorf("probe ran %d times, want 1", n)
	}
	requireMemlockLimit(t, before)
	if err := m.setRlim(1 << 20); !errors.Is(err, unix.EBUSY) {
		t.Errorf("setRlim after the bump: %v, want EBUSY", err)
	}
}

// hasCapSysResource reports whether the process has CAP_SYS_RESOURCE in
// its effective set, which lets setrlimit raise a hard limit.
func hasCapSysResource(t *testing.T) bool {
	t.Helper()

	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		t.Fatalf("capget: %v", err)
	}
	return data[0].Effective&(1<<unix.CAP_SYS_RESOURCE) != 0
}

// TestMemlockBumpRefused runs the default bump on a kernel without memory
// cgroup accounting in a process that may not raise its hard limit: the
// real setrlimit refuses RLIM_INFINITY with EPERM, the bump returns it once
// and does not try again, the limit stays, and the value can no longer be
// changed. A process with CAP_SYS_RESOURCE may raise the limit, so the
// refusal cannot happen there.
func TestMemlockBumpRefused(t *testing.T) {
	if hasCapSysResource(t) {
		t.Skip("CAP_SYS_RESOURCE may raise RLIMIT_MEMLOCK")
	}
	before := memlockLimit(t)
	if before.Max == unix.RLIM_INFINITY {
		t.Skip("the hard RLIMIT_MEMLOCK is already infinite")
	}
	var calls atomic.Int32
	m := memlockState{rlim: unix.RLIM_INFINITY, probe: countingProbe(false, &calls)}

	if err := m.bump(); !errors.Is(err, unix.EPERM) {
		t.Fatalf("bump = %v, want EPERM", err)
	}
	if err := m.bump(); err != nil {
		t.Errorf("second bump = %v, want nil", err)
	}
	if n := calls.Load(); n != 1 {
		t.Errorf("probe ran %d times, want 1", n)
	}
	requireMemlockLimit(t, before)
	if err := m.setRlim(1 << 20); !errors.Is(err, unix.EBUSY) {
		t.Errorf("setRlim after the bump: %v, want EBUSY", err)
	}
}

// TestMemlockBumpConcurrent runs the bump from eight goroutines and
// requires the probe to run once. The probe returns only after every
// goroutine has called the bump, so without the state's lock each of them
// would reach the probe before the first answer is kept.
func TestMemlockBumpConcurrent(t *testing.T) {
	const goroutines = 8
	var calls atomic.Int32
	var started sync.WaitGroup
	started.Add(goroutines)
	probe := countingProbe(true, &calls)
	m := memlockState{rlim: unix.RLIM_INFINITY, probe: func() bool {
		started.Wait()
		return probe()
	}}

	var wg sync.WaitGroup
	for range goroutines {
		wg.Go(func() {
			started.Done()
			m.bump()
		})
	}
	wg.Wait()
	if n := calls.Load(); n != 1 {
		t.Errorf("probe ran %d times, want 1", n)
	}
}
