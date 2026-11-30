// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf.c
// libbpf-source: src/libbpf.h
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: libbpf_prog_type_by_name, libbpf_attach_type_by_name

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// LibbpfProgTypeByName returns the program type and expected attach type a
// program in the section name opens with, from the definition the open
// would pick for it: the first custom section handler that matches name,
// in registration order, or else the first entry of libbpf's section table
// that does, or else the fallback handler, as LibbpfRegisterProgHandler
// describes. A handler gives the types it was registered with.
//
// name is matched as it is. A leading '?' or '!', which the open strips
// from a program's section, is part of the name here, so such a name
// matches no entry of the table. An empty name matches no entry either,
// but does match a section handler registered with an empty section and
// the fallback handler.
//
// A name nothing matches returns ESRCH, with zero types.
func LibbpfProgTypeByName(name string) (progType BpfProgType, attachType BpfAttachType, err error) {
	def, h := findProgSecDef(name)
	switch {
	case h != nil:
		return h.progType, h.attachType, nil
	case def != nil:
		return def.progType, def.attachType, nil
	}
	return 0, 0, &Error{
		Op:    "libbpf_prog_type_by_name",
		Errno: unix.ESRCH,
		Log:   fmt.Sprintf("failed to guess program type from ELF section '%s'", name),
	}
}

// LibbpfAttachTypeByName returns the expected attach type of the section
// name for an attach through BPF_PROG_ATTACH, as libbpf's legacy
// libbpf_attach_type_by_name does: the definition is the one
// LibbpfProgTypeByName finds, and it must be an entry of libbpf's section
// table that libbpf marks attachable. Those are the cgroup, cgroup_skb,
// sockops, sk_skb, sk_msg, sk_reuseport, sk_lookup, lirc_mode2 and
// flow_dissector sections, but for cgroup/skb and the bare sk_skb, which
// have no expected attach type, and xdp, xdp/devmap and xdp/cpumap, but not
// their xdp.frags forms.
//
// It returns EINVAL for a name nothing matches, for a name a custom
// handler matches first, section handler or fallback, whatever its
// callbacks, since libbpf takes the attach type only from its own table,
// and for a table entry that is not attachable, such as kprobe or
// tcx/ingress, even one with an expected attach type. Only the first
// refusal carries libbpf's message; libbpf prints none for the others.
func LibbpfAttachTypeByName(name string) (BpfAttachType, error) {
	const op = "libbpf_attach_type_by_name"

	def, h := findProgSecDef(name)
	if def == nil && h == nil {
		return 0, &Error{
			Op:    op,
			Errno: unix.EINVAL,
			Log:   fmt.Sprintf("failed to guess attach type based on ELF section name '%s'", name),
		}
	}
	if h != nil || def.flags&secAttachable == 0 {
		return 0, &Error{Op: op, Errno: unix.EINVAL}
	}
	return def.attachType, nil
}
