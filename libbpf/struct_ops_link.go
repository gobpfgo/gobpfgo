// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: bpf_map__attach_struct_ops, bpf_map__attach_cgroup_opts, bpf_link__update_map, bpf_link__detach_struct_ops, struct bpf_link_struct_ops

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"errors"
	"fmt"

	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// structOpsLink is what a struct_ops map's link holds besides its
// descriptor: mapFD is the descriptor of the map the link registers when
// the link is a BPF_STRUCT_OPS link, and -1 when the map has no BPF_F_LINK
// and the link is the map itself, registered through its value.
type structOpsLink struct {
	mapFD int
}

// detach unregisters the struct_ops map of the link whose descriptor is fd:
// it closes a BPF link, or deletes the value of a map without BPF_F_LINK,
// whose descriptor stays the object's.
func (l *structOpsLink) detach(fd int) error {
	if l.mapFD < 0 {
		return sys.MapDeleteElem(fd, make([]byte, internalMapKeySize), 0)
	}
	return unix.Close(fd)
}

// BpfMapAttachStructOps registers the struct_ops map m, which BpfObjectLoad
// created, with the kernel: it writes the map's kernel value, with the
// descriptors of its programs, and for a map of a .struct_ops.link section,
// which has BPF_F_LINK, creates a BPF_STRUCT_OPS link, which registers the
// map. For such a map a value set by an earlier attach stays, as the kernel
// does not change it and refuses the write with EBUSY. A map of a
// .struct_ops section is registered by the write itself, and the returned
// link is the map: BpfLinkFD returns the map's descriptor.
//
// BpfLinkDestroy, or BpfLinkDetach, unregisters it: it closes the BPF link,
// or deletes the value of a map without BPF_F_LINK. That needs the map's
// descriptor, so the object must stay open until then. A registration
// without a BPF link outlives the process, a link does not.
//
// It returns EINVAL for a nil map, a map that is not struct_ops and a map
// without a descriptor, after a failed load or BpfObjectClose. A map before
// the load, or one the load did not create, has its placeholder descriptor
// but no kernel value, and its write fails with EINVAL as well. Otherwise it
// returns the kernel's errno when the write or the link creation fails.
func BpfMapAttachStructOps(m *BpfMap) (*BpfLink, error) {
	const op = "bpf_map__attach_struct_ops"

	if err := checkStructOpsAttach(m, op); err != nil {
		return nil, err
	}

	hasLink := m.mapFlags&BPF_F_LINK != 0
	if err := writeStructOpsValue(m, op, hasLink); err != nil {
		return nil, err
	}
	if !hasLink {
		return &BpfLink{fd: m.fd, perfFD: -1, structOps: &structOpsLink{mapFD: -1}}, nil
	}

	fd, err := sys.LinkCreate(&sys.LinkCreateAttr{ProgFD: uint32(m.fd), AttachType: uint32(BPF_STRUCT_OPS)}, nil)
	if err != nil {
		return nil, &Error{Op: op, Errno: errnoFromError(err)}
	}
	return &BpfLink{fd: fd, perfFD: -1, structOps: &structOpsLink{mapFD: m.fd}}, nil
}

// BpfMapAttachCgroupOpts attaches the struct_ops map m, which BpfObjectLoad
// created from a .struct_ops.link section, to the cgroup v2 directory
// cgroupFD through a BPF_STRUCT_OPS link: it writes the map's kernel value,
// with the descriptors of its programs, unless an earlier attach or update
// wrote it, and creates the link with cgroupFD as its target and the
// placement, flags and expected revision of opts, which may be nil, as for
// BpfProgramAttachCgroupOpts. The caller keeps cgroupFD and owns the
// returned link, which BpfLinkDestroy detaches and BpfLinkUpdateMap can
// point at another map.
//
// It returns EINVAL for a nil map, a map that is not struct_ops, a map
// without a descriptor, after a failed load or BpfObjectClose, a map without
// BPF_F_LINK and options with both RelativeFD and RelativeID set, before any
// system call. A map before the load, or one the load did not create, has
// its placeholder descriptor but no kernel value, and fails with EINVAL
// before the system call as well, where libbpf hands the kernel a NULL
// value. Otherwise it returns the kernel's errno when the write or the link
// creation fails.
//
// Only a struct_ops type the kernel attaches to cgroups, such as Linux 7.4's
// bpf_tcp_ops, makes a cgroup link: a kernel with cgroup struct_ops refuses
// a target for any other type with EINVAL, and a cgroupFD that is no cgroup
// v2 directory with EBADF. An older kernel reads only the map of a
// BPF_STRUCT_OPS link, so it ignores the target and the options and
// registers the map for the whole system, as it does for libbpf.
func BpfMapAttachCgroupOpts(m *BpfMap, cgroupFD int, opts *BpfCgroupOpts) (*BpfLink, error) {
	const op = "bpf_map__attach_cgroup_opts"

	if err := checkStructOpsAttach(m, op); err != nil {
		return nil, err
	}
	if m.mapFlags&BPF_F_LINK == 0 {
		return nil, &Error{Op: op, Errno: unix.EINVAL, Log: fmt.Sprintf("map '%s': can't attach to cgroup without BPF_F_LINK", m.name)}
	}
	attr, err := cgroupOptsAttr(opts)
	if err != nil {
		return nil, &Error{Op: op, Errno: unix.EINVAL, Log: fmt.Sprintf("map '%s': relative_fd and relative_id cannot be set at the same time", m.name)}
	}
	if attr == nil {
		attr = &sys.LinkCreateAttr{}
	}

	if err := writeStructOpsValue(m, op, true); err != nil {
		return nil, err
	}

	attr.ProgFD = uint32(m.fd)
	attr.TargetFD = uint32(cgroupFD)
	attr.AttachType = uint32(BPF_STRUCT_OPS)
	fd, err := sys.LinkCreate(attr, nil)
	if err != nil {
		return nil, &Error{Op: op, Errno: errnoFromError(err)}
	}
	return &BpfLink{fd: fd, perfFD: -1, structOps: &structOpsLink{mapFD: m.fd}}, nil
}

// BpfLinkUpdateMap points link, a BPF_STRUCT_OPS link that
// BpfMapAttachStructOps or BpfMapAttachCgroupOpts created, at the
// struct_ops map m: it writes m's kernel value, with the descriptors of its
// programs, unless an earlier attach or update wrote it, and has the kernel
// replace the link's map with m, which then serves what the old map served.
// The link then holds m, so a second update replaces m in turn. The kernel
// takes only a map of the same struct_ops type with BPF_F_LINK, and the TCP
// congestion control type only one of the same name.
//
// It returns EINVAL for a nil map, a map that is not struct_ops and a map
// without a descriptor, after a failed load or BpfObjectClose, and for a
// nil, detached or destroyed link and a link that is no BPF_STRUCT_OPS link
// of this package: a program's link, a link BpfLinkOpen opened, or the link
// of a map registered without BPF_F_LINK. These checks run before any
// system call, and so does the EINVAL of a map without a kernel value, as
// for BpfMapAttachCgroupOpts. Otherwise it returns the kernel's errno:
// EINVAL for a map of another type, and for a map without BPF_F_LINK, which
// the value write has registered by then, as it does for libbpf; ENOLINK
// for a link the kernel detached; EOPNOTSUPP for a type the kernel cannot
// update.
func BpfLinkUpdateMap(link *BpfLink, m *BpfMap) error {
	const op = "bpf_link__update_map"

	if m == nil || !bpfMapIsStructOps(m) || m.stOps == nil {
		return &Error{Op: op, Errno: unix.EINVAL}
	}
	if m.fd < 0 {
		return &Error{Op: op, Errno: unix.EINVAL, Log: fmt.Sprintf("map '%s': can't use BPF map without FD (was it created?)", m.name)}
	}
	if link == nil || link.destroyed || link.detached || link.structOps == nil || link.structOps.mapFD < 0 {
		return &Error{Op: op, Errno: unix.EINVAL}
	}

	if err := writeStructOpsValue(m, op, true); err != nil {
		return err
	}
	// new_map_fd shares new_prog_fd's place in the attribute.
	if err := sys.LinkUpdate(&sys.LinkUpdateAttr{LinkFD: uint32(link.fd), NewProgFD: uint32(m.fd)}); err != nil {
		return &Error{Op: op, Errno: errnoFromError(err)}
	}
	link.structOps.mapFD = m.fd
	return nil
}

// checkStructOpsAttach returns the EINVAL op reports, with libbpf's warning,
// for a struct_ops map attach to a nil map, a map that is not struct_ops or
// a map without a descriptor.
func checkStructOpsAttach(m *BpfMap, op string) error {
	if m == nil {
		return &Error{Op: op, Errno: unix.EINVAL}
	}
	if !bpfMapIsStructOps(m) || m.stOps == nil {
		return &Error{Op: op, Errno: unix.EINVAL, Log: fmt.Sprintf("map '%s': can't attach non-struct_ops map", m.name)}
	}
	if m.fd < 0 {
		return &Error{Op: op, Errno: unix.EINVAL, Log: fmt.Sprintf("map '%s': can't attach BPF map without FD (was it created?)", m.name)}
	}
	return nil
}

// writeStructOpsValue writes the kernel value of the struct_ops map m at
// key 0 and returns op's error when the write fails. The kernel takes a
// map's value once and refuses later writes with EBUSY, which is no error
// when ignoreBusy is set. A map without a kernel value, before the load or
// one the load did not create, fails with EINVAL and a message before the
// system call, where libbpf hands the kernel a NULL value.
func writeStructOpsValue(m *BpfMap, op string, ignoreBusy bool) error {
	if len(m.stOps.kernVData) == 0 {
		return &Error{Op: op, Errno: unix.EINVAL, Log: fmt.Sprintf("map '%s': failed to update the struct_ops value", m.name)}
	}
	err := sys.MapUpdateElem(m.fd, make([]byte, internalMapKeySize), m.stOps.kernVData, 0)
	if err == nil || ignoreBusy && errors.Is(err, unix.EBUSY) {
		return nil
	}
	return &Error{Op: op, Errno: errnoFromError(err)}
}
