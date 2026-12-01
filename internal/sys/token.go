// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/bpf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: bpf_token_create

//go:build linux && (amd64 || arm64)

package sys

import "encoding/binary"

// TokenCreateAttrSize is offsetofend(union bpf_attr, token_create) on
// 64-bit Linux. It is the size libbpf passes to BPF_TOKEN_CREATE.
const TokenCreateAttrSize = 8

// Offsets inside union bpf_attr for the BPF_TOKEN_CREATE command.
const (
	tokenCreateOffFlags   = 0
	tokenCreateOffBpffsFD = 4
)

// TokenCreateAttr is the BPF_TOKEN_CREATE view of union bpf_attr.
type TokenCreateAttr struct {
	Flags   uint32
	BpffsFD uint32
}

// Marshal returns the bytes for bpf(BPF_TOKEN_CREATE, ...).
func (a *TokenCreateAttr) Marshal() []byte {
	buf := make([]byte, TokenCreateAttrSize)

	binary.NativeEndian.PutUint32(buf[tokenCreateOffFlags:], a.Flags)
	binary.NativeEndian.PutUint32(buf[tokenCreateOffBpffsFD:], a.BpffsFD)

	return buf
}

func tokenCreateFieldLayout() []fieldLayout {
	return []fieldLayout{
		{"flags", tokenCreateOffFlags, 4},
		{"bpffs_fd", tokenCreateOffBpffsFD, 4},
	}
}

// TokenCreate derives a BPF token from the BPF filesystem whose root
// directory bpffsFD is open on, with flags, which must be 0, and returns
// its descriptor, which is never 0, 1 or 2, as EnsureGoodFD describes. The
// caller owns it and must close it with unix.Close; bpffsFD stays the
// caller's.
//
// The kernel errno is returned unchanged. A kernel before Linux 6.9 does
// not know the command and returns EINVAL, and so does a newer one for a
// descriptor that is not the root of a BPF filesystem. A caller that may
// not access the directory gets EACCES, one outside the filesystem's user
// namespace or without CAP_BPF in it EPERM, one in the initial user
// namespace EOPNOTSUPP, and a mount that delegates nothing ENOENT.
func TokenCreate(bpffsFD int, flags uint32) (int, error) {
	attr := &TokenCreateAttr{Flags: flags, BpffsFD: uint32(bpffsFD)}
	return bpfFD(BPF_TOKEN_CREATE, attr.Marshal())
}
