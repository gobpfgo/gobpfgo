// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf.c
// libbpf-source: src/bpf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: bpf_program__attach_iter, bpf_iter_create

//go:build linux && (amd64 || arm64)

package libbpf

import "github.com/gobpfgo/gobpfgo/internal/sys"

// BpfIterOpts are the optional settings of BpfProgramAttachIter.
//
// LinkInfo is the raw union bpf_iter_link_info the iterator target takes,
// such as the map descriptor of a bpf_map_elem iterator, in native byte
// order. An empty LinkInfo, nil or not, sends no info pointer and a zero
// length, which selects the target's default iterator. The attach passes
// the bytes to the kernel, which reads them during the call.
type BpfIterOpts struct {
	LinkInfo []byte
}

// BpfProgramAttachIter attaches a loaded iterator program, such as an
// iter/bpf_map program, through a BPF_TRACE_ITER link with no target
// descriptor and the link info in opts, which may be nil. The link does not
// run the program: reading an iterator descriptor that BpfIterCreate makes
// from the link does. It returns EINVAL for a nil or unloaded program and the
// kernel errno when the link is refused.
func BpfProgramAttachIter(prog *BpfProgram, opts *BpfIterOpts) (*BpfLink, error) {
	const op = "bpf_program__attach_iter"

	if err := checkAttachProgram(prog, op); err != nil {
		return nil, err
	}
	var info []byte
	if opts != nil {
		info = opts.LinkInfo
	}

	fd, err := sys.LinkCreateIter(iterAttr(prog), info)
	if err != nil {
		return nil, attachErr(op, err)
	}
	return &BpfLink{fd: fd, perfFD: -1}, nil
}

// iterAttr returns the BPF_LINK_CREATE attribute of an iterator link for the
// loaded prog: the program, target descriptor 0 and BPF_TRACE_ITER.
// sys.LinkCreateIter sends a copy that points at the link info.
func iterAttr(prog *BpfProgram) *sys.LinkCreateAttr {
	return &sys.LinkCreateAttr{
		ProgFD:     uint32(prog.fd),
		AttachType: sys.BPF_TRACE_ITER,
	}
}

// BpfIterCreate creates an iterator from linkFD, the descriptor of an
// iterator link such as BpfLinkFD of a BpfProgramAttachIter link, and returns
// a new descriptor that the caller owns and closes with unix.Close. Reading
// the descriptor runs the iterator program and returns the bytes it wrote
// with bpf_seq_write or bpf_seq_printf; a read of zero bytes ends the
// iteration. Each call makes an independent iterator over the same link.
//
// linkFD is passed to the kernel unchecked: a negative or closed descriptor
// returns EBADF, and a descriptor that is not an iterator link returns
// EINVAL. A failed call returns -1 and an *Error with the kernel errno.
func BpfIterCreate(linkFD int) (int, error) {
	fd, err := sys.IterCreate(linkFD)
	if err != nil {
		return -1, &Error{Op: "bpf_iter_create", Errno: errnoFromError(err)}
	}
	return fd, nil
}
