// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf_internal.h
// libbpf-source: src/bpf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: dup_good_fd, ensure_good_fd, sys_dup3, reuse_fd, sys_bpf_fd

//go:build linux && (amd64 || arm64)

package sys

import "golang.org/x/sys/unix"

// EnsureGoodFD keeps a new descriptor off the standard input, output and
// error numbers. fd and err are the result of the call that created the
// descriptor, so a creation can be passed straight in; an error is returned
// unchanged. A descriptor of 0, 1 or 2 is duplicated with F_DUPFD_CLOEXEC to
// the lowest free number from 3 and closed, so a process that closed one of
// its standard descriptors cannot write program output into a BPF object.
// When the duplication fails, the original is still closed and the fcntl
// errno is returned. A descriptor of 3 or more is returned as it is.
func EnsureGoodFD(fd int, err error) (int, error) {
	if err != nil {
		return -1, err
	}
	if fd >= 3 {
		return fd, nil
	}
	newFD, dupErr := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 3)
	unix.Close(fd)
	if dupErr != nil {
		return -1, dupErr
	}
	return newFD, nil
}

// ReuseFD makes the descriptor number fixedFD refer to the file tmpFD refers
// to, with dup3 and O_CLOEXEC, and closes tmpFD whether or not that works.
// Whatever fixedFD referred to before is closed by the kernel. Code that
// kept fixedFD, such as relocated instructions, then reaches the new file. A
// negative fixedFD is the kernel's EBADF.
func ReuseFD(fixedFD, tmpFD int) error {
	err := unix.Dup3(tmpFD, fixedFD, unix.O_CLOEXEC)
	unix.Close(tmpFD)
	return err
}

// bpfFD issues one bpf() command that returns a new descriptor and keeps the
// descriptor off the standard numbers, as EnsureGoodFD describes.
func bpfFD(cmd uint32, attr []byte) (int, error) {
	fd, err := bpf(cmd, attr)
	if err != nil {
		return -1, err
	}
	return EnsureGoodFD(int(fd), nil)
}
