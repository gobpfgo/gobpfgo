// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package bpf_test

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// TestMapAttachStructOps registers the TCP congestion control of
// struct_ops_link.bpf.o through the object layer: the kernel lists it while
// the Link exists and not after Destroy. It needs root and a kernel with
// BPF_STRUCT_OPS links, from Linux 6.4.
func TestMapAttachStructOps(t *testing.T) {
	if !kernelEnumHas(t, "bpf_link_type", "BPF_LINK_TYPE_STRUCT_OPS") {
		t.Skip("kernel lacks struct_ops links")
	}
	const cc = "gobpfgo_cc_link"
	if ccListed(t, cc) {
		t.Fatalf("congestion control %s is already registered", cc)
	}
	obj := loadObject(t, progsDir+"/struct_ops_link.bpf.o")

	link, err := obj.Map(cc).AttachStructOps()
	if err != nil {
		t.Fatalf("AttachStructOps: %v", err)
	}
	if link.FD() < 0 || !ccListed(t, cc) {
		t.Errorf("after AttachStructOps: link FD %d, %s listed %v", link.FD(), cc, ccListed(t, cc))
	}
	link.Destroy()
	if link.FD() != -1 || ccListed(t, cc) {
		t.Errorf("after Destroy: link FD %d, %s listed %v", link.FD(), cc, ccListed(t, cc))
	}
}

// ccListed reports whether the kernel lists the TCP congestion control.
func ccListed(t *testing.T, name string) bool {
	t.Helper()

	data, err := os.ReadFile("/proc/sys/net/ipv4/tcp_available_congestion_control")
	if err != nil {
		t.Fatalf("read the congestion controls: %v", err)
	}
	return slices.Contains(strings.Fields(string(data)), name)
}
