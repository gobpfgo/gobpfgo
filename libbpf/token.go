// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf.c
// libbpf-commit: 1b5fe836003adb2e5dc649ba600f70523c551d42
// libbpf-symbols: bpf_object_prepare_token, bpf_object__token_fd

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"fmt"
	"os"

	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// tokenPathEnv names the BPF filesystem the prepare derives a token from
// when the open options give none.
const tokenPathEnv = "LIBBPF_BPF_TOKEN_PATH"

// openTokenPath returns the token path of an object opened with opts, which
// may be nil: BpfTokenPath when it is set, or else the value of
// LIBBPF_BPF_TOKEN_PATH when the variable is set, even to an empty string,
// or nil. The path is a copy.
func openTokenPath(opts *BpfObjectOpenOpts) *string {
	if opts != nil && opts.BpfTokenPath != nil {
		path := *opts.BpfTokenPath
		return &path
	}
	if path, ok := os.LookupEnv(tokenPathEnv); ok {
		return &path
	}
	return nil
}

// prepareToken derives obj's BPF token from its token path, as
// BpfObjectOpenOpts.BpfTokenPath describes, and gives obj a feature cache
// whose probes send it. An object that already holds a token keeps it: the
// derive runs once, so a caller such as BpfProgramSetAttachTarget can ask
// for one before the prepare without a second token. An empty path asks for
// no token. A path the caller set is mandatory: a failed open or
// BPF_TOKEN_CREATE fails the prepare with its errno and libbpf's message.
// The default attempt at /sys/fs/bpf is not: its failures leave obj without
// a token and the prepare goes on, printing nothing, since libbpf reports
// them at debug level. The directory descriptor is closed on every path.
func prepareToken(obj *BpfObject) error {
	if obj.tokenFD != 0 {
		return nil
	}
	if obj.tokenPath != nil && *obj.tokenPath == "" {
		return nil
	}
	mandatory := obj.tokenPath != nil
	path := bpfFSDefaultPath
	if mandatory {
		path = *obj.tokenPath
	}

	bpffsFD, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		if !mandatory {
			return nil
		}
		errno := errnoFromError(err)
		return &Error{
			Op:    "bpf_object__load",
			Errno: errno,
			Log:   fmt.Sprintf("object '%s': failed (%s) to open BPF FS mount at '%s'", obj.name, libbpfErrstr(errno), path),
		}
	}
	tokenFD, err := sys.TokenCreate(bpffsFD, 0)
	unix.Close(bpffsFD)
	if err != nil {
		if !mandatory {
			return nil
		}
		errno := errnoFromError(err)
		return &Error{
			Op:    "bpf_object__load",
			Errno: errno,
			Log:   fmt.Sprintf("object '%s': failed (%d) to create BPF token from '%s'", obj.name, -int(errno), path),
		}
	}
	obj.tokenFD = tokenFD
	obj.featCache = newFeatureCache(tokenFD)
	return nil
}

// token returns the BPF token obj's loads send, 0 for none and for a nil
// object, such as a map or program built without one.
func (obj *BpfObject) token() int {
	if obj == nil {
		return 0
	}
	return obj.tokenFD
}

// closeToken closes obj's BPF token, if it has one, and drops the feature
// results probed with it, so nothing sends the closed descriptor's number.
func (obj *BpfObject) closeToken() {
	if obj.tokenFD > 0 {
		unix.Close(obj.tokenFD)
	}
	obj.tokenFD = 0
	obj.featCache = nil
}

// BpfObjectTokenFD returns the descriptor of the BPF token BpfObjectPrepare
// derived for the object, as BpfObjectOpenOpts.BpfTokenPath describes, or
// -1 when it has none: before the prepare, when the token was turned off or
// the default attempt failed, after BpfObjectClose and for a nil object.
// The object owns the token: the caller may pass it to BpfMapCreate with
// BPF_F_TOKEN_FD, but must not close it, and it is closed by
// BpfObjectClose.
func BpfObjectTokenFD(obj *BpfObject) int {
	if obj == nil || obj.tokenFD == 0 {
		return -1
	}
	return obj.tokenFD
}
