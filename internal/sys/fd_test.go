// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package sys

import (
	"errors"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// memfd returns a new memfd named name, which the caller closes.
func memfd(t *testing.T, name string) int {
	t.Helper()

	fd, err := unix.MemfdCreate(name, unix.MFD_CLOEXEC)
	if err != nil {
		t.Fatalf("memfd_create: %v", err)
	}
	return fd
}

// inode returns the inode fd refers to, and false when fd is not open.
func inode(fd int) (uint64, bool) {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return 0, false
	}
	return st.Ino, true
}

// isOpen reports whether fd is an open descriptor.
func isOpen(fd int) bool {
	_, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	return err == nil
}

// TestEnsureGoodFD checks that an error passes through, that a descriptor
// from 3 up is kept, and that descriptor 0 is moved to a close-on-exec
// number from 3 up and closed. It closes the test's standard input for a
// moment to get descriptor 0, so it does not run in parallel, and it skips
// when descriptor 0 is not a standard input it may close: missing, or an
// anonymous inode such as the runtime's epoll descriptor.
func TestEnsureGoodFD(t *testing.T) {
	if fd, err := EnsureGoodFD(-1, unix.EMFILE); fd != -1 || !errors.Is(err, unix.EMFILE) {
		t.Errorf("EnsureGoodFD(-1, EMFILE) = %d, %v, want -1, EMFILE", fd, err)
	}
	high := memfd(t, "gobpfgo-high")
	defer unix.Close(high)
	if fd, err := EnsureGoodFD(high, nil); fd != high || err != nil {
		t.Errorf("EnsureGoodFD(%d) = %d, %v, want it unchanged", high, fd, err)
	}

	if target, err := os.Readlink("/proc/self/fd/0"); err != nil || strings.HasPrefix(target, "anon_inode:") {
		t.Skipf("descriptor 0 is %q (%v), not a standard input to close", target, err)
	}
	stdin, err := unix.FcntlInt(0, unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		t.Fatalf("save stdin: %v", err)
	}
	defer func() {
		if err := unix.Dup3(stdin, 0, 0); err != nil {
			t.Errorf("restore stdin: %v", err)
		}
		unix.Close(stdin)
	}()
	unix.Close(0)

	low, err := unix.MemfdCreate("gobpfgo-low", unix.MFD_CLOEXEC)
	if err != nil {
		t.Fatalf("memfd_create: %v", err)
	}
	if low != 0 {
		unix.Close(low)
		t.Skipf("memfd_create returned %d, not the free descriptor 0", low)
	}
	ino, _ := inode(low)

	fd, err := EnsureGoodFD(low, nil)
	if err != nil {
		t.Fatalf("EnsureGoodFD(0): %v", err)
	}
	defer unix.Close(fd)
	if got, _ := inode(fd); fd < 3 || got != ino {
		t.Errorf("EnsureGoodFD(0) = %d with inode %d, want the memfd's inode %d from 3 up", fd, got, ino)
	}
	if flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err != nil || flags&unix.FD_CLOEXEC == 0 {
		t.Errorf("descriptor flags %#x, %v, want FD_CLOEXEC", flags, err)
	}
	if isOpen(0) {
		t.Error("descriptor 0 is still open")
	}
}

// TestReuseFD checks that ReuseFD makes the fixed number refer to the
// temporary descriptor's file and closes the temporary descriptor, and that
// a negative fixed number is EBADF and still closes it.
func TestReuseFD(t *testing.T) {
	fixed, tmp := memfd(t, "gobpfgo-fixed"), memfd(t, "gobpfgo-tmp")
	defer unix.Close(fixed)
	want, _ := inode(tmp)
	if err := ReuseFD(fixed, tmp); err != nil {
		t.Fatalf("ReuseFD: %v", err)
	}
	if got, ok := inode(fixed); !ok || got != want {
		t.Errorf("fixed descriptor inode %d, want the temporary's %d", got, want)
	}
	if isOpen(tmp) {
		t.Error("temporary descriptor is still open")
	}

	tmp = memfd(t, "gobpfgo-tmp")
	if err := ReuseFD(-1, tmp); !errors.Is(err, unix.EBADF) {
		t.Errorf("ReuseFD(-1) = %v, want EBADF", err)
	}
	if isOpen(tmp) {
		t.Error("temporary descriptor is still open after the failed reuse")
	}
}
