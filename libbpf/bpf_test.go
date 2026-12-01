// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

// devNullFD returns a descriptor of /dev/null, which is no BPF object, open
// until the test ends.
func devNullFD(t *testing.T) int {
	t.Helper()

	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatalf("open %s: %v", os.DevNull, err)
	}
	t.Cleanup(func() { f.Close() })
	return int(f.Fd())
}

// checkFDCallError requires err to be an *Error with op and errno. A kernel
// that refuses bpf() to the caller with EPERM, as Linux 5.10 does with
// unprivileged BPF disabled, skips the test.
func checkFDCallError(t *testing.T, what string, err error, op string, errno unix.Errno) {
	t.Helper()

	if errors.Is(err, unix.EPERM) {
		t.Skipf("bpf() not permitted: %v", err)
	}
	var e *Error
	if !errors.As(err, &e) || e.Op != op || e.Errno != errno {
		t.Errorf("%s = %#v, want op %s and %v", what, err, op, errno)
	}
}

// TestBpfMapInfoByFDErrors checks that BpfMapInfoByFD passes its descriptor
// to the kernel unchecked and returns the kernel's errno: EBADFD for -1 and
// EINVAL for /dev/null, which is no BPF object. A failed call returns no
// info.
func TestBpfMapInfoByFDErrors(t *testing.T) {
	for _, tc := range []struct {
		name  string
		fd    int
		errno unix.Errno
	}{
		{"descriptor -1", -1, unix.EBADFD},
		{"/dev/null", devNullFD(t), unix.EINVAL},
	} {
		t.Run(tc.name, func(t *testing.T) {
			info, err := BpfMapInfoByFD(tc.fd)
			if info != nil {
				t.Errorf("info = %+v, want nil", info)
			}
			checkFDCallError(t, "BpfMapInfoByFD", err, "bpf_map_get_info_by_fd", tc.errno)
		})
	}
}

// TestBpfProgBindMapErrors checks that BpfProgBindMap passes both
// descriptors to the kernel unchecked and returns the kernel's errno: EBADF
// for a program descriptor of -1, whatever the map descriptor, and EINVAL
// for /dev/null as the program, which the kernel checks before the map.
// The map side of the check needs a loaded program and is covered by
// TestBpfProgBindMapRefused.
func TestBpfProgBindMapErrors(t *testing.T) {
	devNull := devNullFD(t)
	for _, tc := range []struct {
		name          string
		progFD, mapFD int
		errno         unix.Errno
	}{
		{"both -1", -1, -1, unix.EBADF},
		{"program -1", -1, devNull, unix.EBADF},
		{"program /dev/null", devNull, -1, unix.EINVAL},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := BpfProgBindMap(tc.progFD, tc.mapFD)
			checkFDCallError(t, "BpfProgBindMap", err, "bpf_prog_bind_map", tc.errno)
		})
	}
}
