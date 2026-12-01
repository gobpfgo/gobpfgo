// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// memlockChildEnv, when set to a JSON memlockCase, makes the test binary run
// that case and print its memlockResult instead of running the tests; see
// memlockChild. RLIMIT_MEMLOCK is raised once per process, so every case
// needs a process of its own.
const memlockChildEnv = "GOBPFGO_TEST_MEMLOCK"

const (
	// memcgAccountKernel is Linux 5.11, the first kernel that charges BPF
	// memory to the memory cgroup instead of RLIMIT_MEMLOCK.
	memcgAccountKernel = 5<<16 | 11<<8
	// memlockMapEntries is the size the cases give the counts array of
	// kprobe.bpf.o: 8 MiB of 8-byte values.
	memlockMapEntries = 1 << 20
	// memlockSmallLimit is an RLIMIT_MEMLOCK the resized object does not
	// fit in.
	memlockSmallLimit = 1 << 20
	// memlockLargeLimit fits the resized object.
	memlockLargeLimit = 256 << 20
)

// memlockBumpWarning is libbpf's warning when the prepare cannot raise
// RLIMIT_MEMLOCK; %s is the errno.
const memlockBumpWarning = "Failed to bump RLIMIT_MEMLOCK (err = %s), you might need to do it explicitly!\n"

// memlockCase is one run of memlockChild: the RLIMIT_MEMLOCK the child gives
// itself, soft and hard, before anything else, or 0 to keep its own, and
// the value it passes LibbpfSetMemlockRlim before the open, when Set is not
// nil. With RefusedOpts the child calls BpfMapCreate with options of a
// wrong size instead of loading the object.
type memlockCase struct {
	Limit       uint64  `json:"limit"`
	Set         *uint64 `json:"set"`
	RefusedOpts bool    `json:"refused_opts"`
}

// memlockResult is what memlockChild saw: the errno of the load or of
// BpfMapCreate, 0 for success, the messages the load printed,
// RLIMIT_MEMLOCK after it, and the errno of a LibbpfSetMemlockRlim call
// after it with the call its *Error names.
type memlockResult struct {
	LoadErrno     syscall.Errno `json:"load_errno"`
	Prints        []printedMsg  `json:"prints"`
	Limit         unix.Rlimit   `json:"limit"`
	SetAfterErrno syscall.Errno `json:"set_after_errno"`
	SetAfterOp    string        `json:"set_after_op"`
}

// memlockChild runs the JSON memlockCase spec and prints its memlockResult
// on standard output. It returns the exit status.
func memlockChild(spec string) int {
	var c memlockCase
	if err := json.Unmarshal([]byte(spec), &c); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	r, err := runMemlockCase(c)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if err := json.NewEncoder(os.Stdout).Encode(r); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

// runMemlockCase gives the process the case's limit, saving the one it had
// and restoring it before it returns, sets the case's value, and loads
// kprobe.bpf.o with its counts array resized to memlockMapEntries, or calls
// BpfMapCreate with refused options.
func runMemlockCase(c memlockCase) (memlockResult, error) {
	var r memlockResult
	if c.Limit != 0 {
		var saved unix.Rlimit
		if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &saved); err != nil {
			return r, err
		}
		if err := unix.Setrlimit(unix.RLIMIT_MEMLOCK, &unix.Rlimit{Cur: c.Limit, Max: c.Limit}); err != nil {
			return r, fmt.Errorf("lower RLIMIT_MEMLOCK: %w", err)
		}
		defer unix.Setrlimit(unix.RLIMIT_MEMLOCK, &saved)
	}
	if c.Set != nil {
		if err := LibbpfSetMemlockRlim(uintptr(*c.Set)); err != nil {
			return r, fmt.Errorf("set the value before the load: %w", err)
		}
	}

	prev := LibbpfSetPrint(func(level LibbpfPrintLevel, msg string) {
		r.Prints = append(r.Prints, printedMsg{level, msg})
	})
	loadErr, err := memlockLoad(c)
	LibbpfSetPrint(prev)
	if err != nil {
		return r, err
	}
	r.LoadErrno = errnoOf(loadErr)

	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &r.Limit); err != nil {
		return r, err
	}
	err = LibbpfSetMemlockRlim(memlockLargeLimit)
	r.SetAfterErrno = errnoOf(err)
	if e, ok := err.(*Error); ok {
		r.SetAfterOp = e.Op
	}
	return r, nil
}

// memlockLoad loads the resized kprobe.bpf.o and returns the load's error,
// or with c.RefusedOpts the error of BpfMapCreate with options of a wrong
// size. It returns a second error when the object does not open or resize.
func memlockLoad(c memlockCase) (loadErr, err error) {
	if c.RefusedOpts {
		_, loadErr = BpfMapCreate(BPF_MAP_TYPE_ARRAY, "", 4, 8, 1, &BpfMapCreateOpts{Sz: 1})
		return loadErr, nil
	}
	obj, err := BpfObjectOpenFile(transcriptObject, nil)
	if err != nil {
		return nil, err
	}
	defer BpfObjectClose(obj)
	if err := BpfMapSetMaxEntries(BpfObjectFindMapByName(obj, "counts"), memlockMapEntries); err != nil {
		return nil, err
	}
	return BpfObjectLoad(obj), nil
}

// runMemlockChild runs c in a new process of the test binary and returns
// its result.
func runMemlockChild(t *testing.T, c memlockCase) memlockResult {
	t.Helper()

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	spec, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self)
	cmd.Env = append(os.Environ(), memlockChildEnv+"="+string(spec))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("memlock child %s: %v: %s", spec, err, stderr.Bytes())
	}
	var r memlockResult
	if err := json.Unmarshal(out, &r); err != nil {
		t.Fatalf("memlock child %s printed %q: %v", spec, out, err)
	}
	return r
}

// memlockValue returns a pointer to v, for memlockCase.Set.
func memlockValue(v uint64) *uint64 {
	return &v
}

// TestMemlockLoad loads kprobe.bpf.o, resized to need 8 MiB, in a process
// of its own whose RLIMIT_MEMLOCK the case sets, as root. On a kernel before
// 5.11, which charges BPF memory to RLIMIT_MEMLOCK, the load raises the
// limit to the value LibbpfSetMemlockRlim set, RLIM_INFINITY by default,
// over the limit the process had, small or large, and then refuses another
// value with EBUSY; with the value 0 the limit stays and the load fails
// with the kernel's EPERM. From 5.11 the memory accounting probe passes,
// the limit stays whatever it was, every load succeeds and the value can
// still be set. BpfMapCreate raises the limit before it refuses options of
// a wrong size with EINVAL. Nothing prints libbpf's warning about the
// limit. Raising a hard limit needs CAP_SYS_RESOURCE.
func TestMemlockLoad(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if !hasCapSysResource(t) {
		t.Skip("needs CAP_SYS_RESOURCE to raise RLIMIT_MEMLOCK")
	}
	memcg := getKernelVersion() >= memcgAccountKernel

	for _, tc := range []struct {
		name string
		c    memlockCase
		// raised is the limit before 5.11, and loadErrno and memcgErrno
		// the load's errno before 5.11 and from it.
		raised                uint64
		loadErrno, memcgErrno syscall.Errno
	}{
		{"default", memlockCase{Limit: memlockSmallLimit}, unix.RLIM_INFINITY, 0, 0},
		{"caller's limit", memlockCase{Limit: memlockLargeLimit}, unix.RLIM_INFINITY, 0, 0},
		{"explicit value", memlockCase{Limit: memlockSmallLimit, Set: memlockValue(memlockLargeLimit)}, memlockLargeLimit, 0, 0},
		{"explicit infinity", memlockCase{Limit: memlockSmallLimit, Set: memlockValue(unix.RLIM_INFINITY)}, unix.RLIM_INFINITY, 0, 0},
		{"turned off", memlockCase{Limit: memlockSmallLimit, Set: memlockValue(0)}, memlockSmallLimit, unix.EPERM, 0},
		{"refused map options", memlockCase{Limit: memlockSmallLimit, RefusedOpts: true}, unix.RLIM_INFINITY, unix.EINVAL, unix.EINVAL},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := runMemlockChild(t, tc.c)

			wantLimit, wantLoad, wantSet := tc.raised, tc.loadErrno, unix.EBUSY
			if memcg {
				wantLimit, wantLoad, wantSet = tc.c.Limit, tc.memcgErrno, 0
			}
			if r.LoadErrno != wantLoad {
				t.Errorf("load errno = %v, want %v", r.LoadErrno, wantLoad)
			}
			if want := (unix.Rlimit{Cur: wantLimit, Max: wantLimit}); r.Limit != want {
				t.Errorf("RLIMIT_MEMLOCK after the load = %+v, want %+v", r.Limit, want)
			}
			requireSetAfter(t, r, wantSet)
			if i := slices.IndexFunc(r.Prints, isMemlockBumpWarning); i >= 0 {
				t.Errorf("the load printed %q", r.Prints[i].Msg)
			}
		})
	}
}

// requireSetAfter fails the test unless the child's LibbpfSetMemlockRlim
// after the load returned want, as an *Error of libbpf_set_memlock_rlim
// when want is not 0.
func requireSetAfter(t *testing.T, r memlockResult, want syscall.Errno) {
	t.Helper()

	wantOp := ""
	if want != 0 {
		wantOp = "libbpf_set_memlock_rlim"
	}
	if r.SetAfterErrno != want || r.SetAfterOp != wantOp {
		t.Errorf("LibbpfSetMemlockRlim after the load = %v from %q, want %v from %q", r.SetAfterErrno, r.SetAfterOp, want, wantOp)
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

// isMemlockBumpWarning reports whether m is libbpf's warning about the
// limit, with any errno.
func isMemlockBumpWarning(m printedMsg) bool {
	var errstr string
	n, _ := fmt.Sscanf(m.Msg, "libbpf: Failed to bump RLIMIT_MEMLOCK (err = %s", &errstr)
	return n == 1
}

// TestPrintMemlockBumpRefused loads kprobe.bpf.o in a process of its own
// that may not use bpf() and may not raise its hard RLIMIT_MEMLOCK. The
// memory accounting probe fails, so the prepare tries to raise the limit to
// RLIM_INFINITY, and the kernel refuses with EPERM: the prepare prints
// libbpf's warning, once and first, goes on and fails at its first load;
// the limit stays, and the value can no longer be set.
func TestPrintMemlockBumpRefused(t *testing.T) {
	if hasCapSysResource(t) {
		t.Skip("CAP_SYS_RESOURCE may raise RLIMIT_MEMLOCK")
	}
	refused := bpfRefusedErrno(t)
	var before unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &before); err != nil {
		t.Fatal(err)
	}
	if before.Max == unix.RLIM_INFINITY {
		t.Skip("the hard RLIMIT_MEMLOCK is already infinite")
	}

	r := runMemlockChild(t, memlockCase{})
	if r.LoadErrno != refused {
		t.Errorf("load errno = %v, want the kernel's %v", r.LoadErrno, refused)
	}
	want := warnMsg(fmt.Sprintf(memlockBumpWarning, libbpfErrstr(unix.EPERM)))
	if len(r.Prints) == 0 || r.Prints[0] != want {
		t.Errorf("first print of %s, want %v", formatPrints(r.Prints), want)
	}
	if n := len(slices.DeleteFunc(slices.Clone(r.Prints), func(m printedMsg) bool { return !isMemlockBumpWarning(m) })); n != 1 {
		t.Errorf("the warning printed %d times, want 1", n)
	}
	if r.Limit != before {
		t.Errorf("RLIMIT_MEMLOCK after the load = %+v, want %+v", r.Limit, before)
	}
	requireSetAfter(t, r, unix.EBUSY)
}
