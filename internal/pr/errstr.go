// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf_utils.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: libbpf_errstr

//go:build linux && (amd64 || arm64)

package pr

import (
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

// enotsupp is the kernel's ENOTSUPP, which linux/errno.h exposes to the
// kernel only.
const enotsupp = syscall.Errno(524)

// errnoNames are the errnos libbpf_errstr names.
var errnoNames = map[syscall.Errno]string{
	unix.E2BIG:           "E2BIG",
	unix.EACCES:          "EACCES",
	unix.EADDRINUSE:      "EADDRINUSE",
	unix.EADDRNOTAVAIL:   "EADDRNOTAVAIL",
	unix.EAGAIN:          "EAGAIN",
	unix.EALREADY:        "EALREADY",
	unix.EBADF:           "EBADF",
	unix.EBADFD:          "EBADFD",
	unix.EBUSY:           "EBUSY",
	unix.ECANCELED:       "ECANCELED",
	unix.ECHILD:          "ECHILD",
	unix.EDEADLK:         "EDEADLK",
	unix.EDOM:            "EDOM",
	unix.EEXIST:          "EEXIST",
	unix.EFAULT:          "EFAULT",
	unix.EFBIG:           "EFBIG",
	unix.EILSEQ:          "EILSEQ",
	unix.EINPROGRESS:     "EINPROGRESS",
	unix.EINTR:           "EINTR",
	unix.EINVAL:          "EINVAL",
	unix.EIO:             "EIO",
	unix.EISDIR:          "EISDIR",
	unix.ELOOP:           "ELOOP",
	unix.EMFILE:          "EMFILE",
	unix.EMLINK:          "EMLINK",
	unix.EMSGSIZE:        "EMSGSIZE",
	unix.ENAMETOOLONG:    "ENAMETOOLONG",
	unix.ENFILE:          "ENFILE",
	unix.ENODATA:         "ENODATA",
	unix.ENODEV:          "ENODEV",
	unix.ENOENT:          "ENOENT",
	unix.ENOEXEC:         "ENOEXEC",
	unix.ENOLINK:         "ENOLINK",
	unix.ENOMEM:          "ENOMEM",
	unix.ENOSPC:          "ENOSPC",
	unix.ENOTBLK:         "ENOTBLK",
	unix.ENOTDIR:         "ENOTDIR",
	enotsupp:             "ENOTSUPP",
	unix.ENOTTY:          "ENOTTY",
	unix.ENXIO:           "ENXIO",
	unix.EOPNOTSUPP:      "EOPNOTSUPP",
	unix.EOVERFLOW:       "EOVERFLOW",
	unix.EPERM:           "EPERM",
	unix.EPIPE:           "EPIPE",
	unix.EPROTO:          "EPROTO",
	unix.EPROTONOSUPPORT: "EPROTONOSUPPORT",
	unix.ERANGE:          "ERANGE",
	unix.EROFS:           "EROFS",
	unix.ESPIPE:          "ESPIPE",
	unix.ESRCH:           "ESRCH",
	unix.ETXTBSY:         "ETXTBSY",
	unix.EUCLEAN:         "EUCLEAN",
	unix.EXDEV:           "EXDEV",
}

// Errstr formats errno as libbpf's messages do: the negated name of an
// errno libbpf knows, such as -ENOMEM, and the negated number otherwise.
func Errstr(errno syscall.Errno) string {
	if name, ok := errnoNames[errno]; ok {
		return "-" + name
	}
	return strconv.Itoa(-int(errno))
}
