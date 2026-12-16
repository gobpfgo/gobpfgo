// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf.c
// libbpf-commit: cd87fc1534600d92aaaad4b8bc086d0b3b2da4f5
// libbpf-symbols: perf_event_open_probe, perf_event_open_tracepoint, perf_buffer__open_cpu_buf

//go:build linux && (amd64 || arm64)

package sys

import "golang.org/x/sys/unix"

// PerfEventAttrSize is sizeof(struct perf_event_attr) in the pinned
// include/uapi/linux/perf_event.h, PERF_ATTR_SIZE_VER10, which ends with
// the sample_simd_* fields. libbpf passes this size to perf_event_open.
const PerfEventAttrSize = 176

// perfEventAttrGoSize is the size of unix.PerfEventAttr, which ends with
// sig_data at PERF_ATTR_SIZE_VER7. TestPerfEventAttrPadded checks it.
const perfEventAttrGoSize = 128

// perfEventAttrPadded extends unix.PerfEventAttr with zero bytes up to
// PerfEventAttrSize. The embedded attribute is the first field, at offset
// 0, so its address is the address of all PerfEventAttrSize bytes.
type perfEventAttrPadded struct {
	unix.PerfEventAttr
	//lint:ignore U1000 the field pads the struct to the kernel's attribute size; the test reads it and the call passes its bytes.
	pad [PerfEventAttrSize - perfEventAttrGoSize]byte
}

// PerfEventOpen calls perf_event_open with a copy of attr followed by zero
// bytes up to PerfEventAttrSize, so attr.Size may be PerfEventAttrSize, as
// libbpf's sizeof(struct perf_event_attr) is. A kernel with a smaller struct
// accepts the larger size as long as every byte past its own struct is
// zero: the pad always is, and the fields of attr past it must be. attr is
// only read: a size the kernel writes back with E2BIG goes to the copy.
//
// A nil attr or an attr.Size past PerfEventAttrSize returns EINVAL without
// calling the kernel; otherwise the result is perf_event_open's descriptor,
// which the caller owns, or its errno.
func PerfEventOpen(attr *unix.PerfEventAttr, pid, cpu, groupFD, flags int) (int, error) {
	if attr == nil || attr.Size > PerfEventAttrSize {
		return -1, unix.EINVAL
	}
	padded := perfEventAttrPadded{PerfEventAttr: *attr}
	return unix.PerfEventOpen(&padded.PerfEventAttr, pid, cpu, groupFD, flags)
}
