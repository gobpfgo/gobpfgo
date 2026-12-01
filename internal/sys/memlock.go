// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/bpf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: probe_memcg_account, libbpf_set_memlock_rlim, bump_rlimit_memlock

//go:build linux && (amd64 || arm64)

package sys

import (
	"encoding/binary"
	"runtime"
	"sync"

	"golang.org/x/sys/unix"
)

// memcgProbeAttrSize is offsetofend(union bpf_attr, prog_token_fd) on 64-bit
// Linux, the attribute size of the memory accounting probe's BPF_PROG_LOAD.
const memcgProbeAttrSize = 148

// memcgProbeProgram returns the memory accounting probe's program, call
// bpf_ktime_get_coarse_ns; exit, and its NUL-terminated license.
func memcgProbeProgram() (insns, license []byte) {
	insns = make([]byte, 16)
	insns[0] = 0x85 // call helper
	binary.NativeEndian.PutUint32(insns[4:], BPF_FUNC_ktime_get_coarse_ns)
	insns[8] = 0x95 // exit
	return insns, []byte("GPL\x00")
}

// memcgProbeAttr returns the memory accounting probe's BPF_PROG_LOAD
// attribute for the program insns and the NUL-terminated license: a socket
// filter with no other field set, memcgProbeAttrSize bytes long.
func memcgProbeAttr(insns, license []byte) []byte {
	attr := &ProgLoadAttr{
		ProgType: BPF_PROG_TYPE_SOCKET_FILTER,
		InsnCnt:  uint32(len(insns) / 8),
		Insns:    uint64(addr(insns)),
		License:  uint64(addr(license)),
	}
	return attr.Marshal()[:memcgProbeAttrSize]
}

// probeMemcgAccount reports whether the kernel charges BPF maps and programs
// to the memory cgroup instead of RLIMIT_MEMLOCK, as Linux does from 5.11.
// It loads a socket filter that calls bpf_ktime_get_coarse_ns, a helper of
// the same release. The load is sent once, without ProgLoad's EAGAIN retry
// and without raising the limit, and every failure reports the accounting
// missing: an unknown helper, a refused privilege, the limit itself and a
// signal that interrupts the verifier alike.
func probeMemcgAccount() bool {
	insns, license := memcgProbeProgram()
	fd, err := bpfFD(BPF_PROG_LOAD, memcgProbeAttr(insns, license))
	runtime.KeepAlive(insns)
	runtime.KeepAlive(license)
	if err != nil {
		return false
	}
	unix.Close(fd)
	return true
}

// memlockState is the process's RLIMIT_MEMLOCK setup: the value the bump
// sets and whether it has run. Its mutex makes the probe run once and keeps
// a bump and a change of the value from interleaving.
type memlockState struct {
	mu sync.Mutex
	// rlim is the value bump gives RLIMIT_MEMLOCK, RLIM_INFINITY until
	// setRlim changes it; 0 turns the bump off.
	rlim uint64
	// bumped is set when bump has run on a kernel without memory cgroup
	// accounting, whether setrlimit succeeded or not. From then on bump
	// does nothing and setRlim refuses.
	bumped bool
	// probe reports whether the kernel has memory cgroup accounting;
	// probed and memcg keep its answer for the life of the state.
	probe  func() bool
	probed bool
	memcg  bool
}

// memlock is the process-wide state of BumpRlimitMemlock and SetMemlockRlim.
var memlock = memlockState{rlim: unix.RLIM_INFINITY, probe: probeMemcgAccount}

// memcgAccount runs the probe on the first call and returns its answer. The
// caller holds m.mu.
func (m *memlockState) memcgAccount() bool {
	if !m.probed {
		m.memcg = m.probe()
		m.probed = true
	}
	return m.memcg
}

// bump sets RLIMIT_MEMLOCK, soft and hard limit, to m.rlim the first time it
// runs on a kernel without memory cgroup accounting, and returns the errno
// of a refused setrlimit. On a kernel with the accounting, after an earlier
// bump and with m.rlim 0 it changes nothing and returns nil.
func (m *memlockState) bump() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.bumped || m.memcgAccount() {
		return nil
	}
	m.bumped = true
	if m.rlim == 0 {
		return nil
	}
	return unix.Setrlimit(unix.RLIMIT_MEMLOCK, &unix.Rlimit{Cur: m.rlim, Max: m.rlim})
}

// setRlim makes bytes the value bump sets, or turns the bump off when bytes
// is 0. It returns EBUSY once a bump has run.
func (m *memlockState) setRlim(bytes uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.bumped {
		return unix.EBUSY
	}
	m.rlim = bytes
	return nil
}

// BumpRlimitMemlock raises the process's RLIMIT_MEMLOCK where the kernel
// charges BPF memory to it. The first call probes whether the kernel
// charges BPF maps and programs to the memory cgroup, as Linux does from
// 5.11, and keeps the answer for the life of the process. Without that
// accounting the first call sets the soft and the hard limit to the value
// of SetMemlockRlim, RLIM_INFINITY by default, whatever the limit was, and
// returns the errno of a refused setrlimit, EPERM for a process without
// CAP_SYS_RESOURCE that asks for more than its hard limit; later calls
// change nothing and return nil, as does every call on a kernel with the
// accounting. MapCreate, ProgLoad and BtfLoad call it first and go on
// whatever it returns.
func BumpRlimitMemlock() error {
	return memlock.bump()
}

// SetMemlockRlim sets the value BumpRlimitMemlock gives RLIMIT_MEMLOCK, in
// bytes; 0 keeps it from changing the limit. It returns EBUSY once
// BumpRlimitMemlock has run on a kernel without memory cgroup accounting,
// and nil otherwise, also after any number of loads on a kernel with it.
func SetMemlockRlim(bytes uint64) error {
	return memlock.setRlim(bytes)
}
