// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package bpf_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// structOpsLockPath is the lock file the struct_ops tests of the bpf and
// libbpf packages share. The TCP congestion controls those fixtures register
// are kernel-global, and go test runs the two packages in parallel, so a
// second registration would fail with EBUSY. The path is the same file in
// both packages, and it is opened read-only so a lock file root created is
// still usable by an unprivileged run and the other way around.
var structOpsLockPath = filepath.Join(os.TempDir(), "gobpfgo-struct-ops-test.lock")

// lockStructOps takes the exclusive flock that serializes the tests which
// register a struct_ops congestion control, and releases it when t ends.
// The flock is across processes, so the libbpf package's test binary waits
// for this one and the other way around. A lock error fails the test.
func lockStructOps(t *testing.T) {
	t.Helper()

	// Open an existing lock file without O_CREAT: fs.protected_regular
	// refuses a root O_CREAT open of a file another user owns in /tmp,
	// and the test binaries of the two packages may run as different
	// users.
	f, err := os.Open(structOpsLockPath)
	if errors.Is(err, fs.ErrNotExist) {
		f, err = os.OpenFile(structOpsLockPath, os.O_CREATE|os.O_EXCL|os.O_RDONLY, 0o444)
		if errors.Is(err, fs.ErrExist) {
			f, err = os.Open(structOpsLockPath)
		}
	}
	if err != nil {
		t.Fatalf("open struct_ops lock %s: %v", structOpsLockPath, err)
	}
	for {
		err = unix.Flock(int(f.Fd()), unix.LOCK_EX)
		if err != unix.EINTR {
			break
		}
	}
	if err != nil {
		f.Close()
		t.Fatalf("lock %s: %v", structOpsLockPath, err)
	}
	t.Cleanup(func() {
		unix.Flock(int(f.Fd()), unix.LOCK_UN)
		f.Close()
	})
}
