// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package bpf_test

import (
	"errors"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/gobpfgo/gobpfgo/bpf"
	"github.com/gobpfgo/gobpfgo/internal/btf"
	"github.com/gobpfgo/gobpfgo/libbpf"
)

const (
	structOpsLinkObject = progsDir + "/struct_ops_link.bpf.o"

	// linkCC is the congestion control both struct_ops maps of
	// struct_ops_link.bpf.o register, gobpfgo_cc_link and gobpfgo_cc_link2.
	linkCC = "gobpfgo_cc_link"
)

// TestMapAttachStructOps registers the TCP congestion control of
// struct_ops_link.bpf.o through the object layer: the kernel lists it while
// the Link exists and not after Destroy. It needs root and a kernel with
// BPF_STRUCT_OPS links, from Linux 6.4.
func TestMapAttachStructOps(t *testing.T) {
	if !kernelEnumHas(t, "bpf_link_type", "BPF_LINK_TYPE_STRUCT_OPS") {
		t.Skip("kernel lacks struct_ops links")
	}
	lockStructOps(t)
	const cc = "gobpfgo_cc_link"
	if ccListed(t, cc) {
		t.Fatalf("congestion control %s is already registered", cc)
	}
	obj := loadObject(t, structOpsLinkObject)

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

// kernelFuncHas reports whether the running kernel's BTF has the function
// name.
func kernelFuncHas(t *testing.T, name string) bool {
	t.Helper()

	return kernelBTF(t).Find(name, btf.KindFunc) != nil
}

// requireStructOpsLink skips the test on a kernel without BPF_STRUCT_OPS
// links of struct_ops maps, which Linux 6.4 added with
// bpf_struct_ops_link_create, and fails it when linkCC is registered.
func requireStructOpsLink(t *testing.T) {
	t.Helper()

	if !kernelFuncHas(t, "bpf_struct_ops_link_create") {
		t.Skip("kernel lacks struct_ops links")
	}
	if ccListed(t, linkCC) {
		t.Fatalf("congestion control %s is already registered", linkCC)
	}
}

// TestMapAttachCgroupOptsRefused checks the refusals of
// Map.AttachCgroupOpts and Link.UpdateMap before any system call, on
// struct_ops_link.bpf.o before the load: a map that is not struct_ops, a
// struct_ops map without a kernel value, and both a relative descriptor
// and id in the options are the core EINVAL, and so is an update of a nil
// link or to a nil map.
func TestMapAttachCgroupOptsRefused(t *testing.T) {
	t.Parallel()

	obj := openObject(t, structOpsLinkObject)
	cc, bss := obj.Map(linkCC), obj.Map("struct_o.bss")
	attach := func(m *bpf.Map, opts *libbpf.BpfCgroupOpts) error {
		link, err := m.AttachCgroupOpts(-1, opts)
		if link != nil {
			link.Destroy()
			return errors.New("returned a Link")
		}
		return err
	}
	checkCoreErrno(t, "AttachCgroupOpts of .bss", attach(bss, nil), syscall.EINVAL)
	checkCoreErrno(t, "AttachCgroupOpts before Load", attach(cc, nil), syscall.EINVAL)
	checkCoreErrno(t, "AttachCgroupOpts with RelativeFD and RelativeID",
		attach(cc, &libbpf.BpfCgroupOpts{RelativeFD: 1, RelativeID: 1}), syscall.EINVAL)
	checkCoreErrno(t, "UpdateMap of a nil Link", (*bpf.Link)(nil).UpdateMap(cc), syscall.EINVAL)
	checkCoreErrno(t, "UpdateMap to a nil Map", (*bpf.Link)(nil).UpdateMap(nil), syscall.EINVAL)
}

// TestMapAttachCgroupOpts attaches gobpfgo_cc_link of struct_ops_link.bpf.o
// to the cgroup v2 root with Map.AttachCgroupOpts. A kernel before Linux
// 7.4, which attaches no struct_ops to cgroups, ignores the target and
// registers the congestion control for the whole system until Destroy; a
// kernel that attaches some types to cgroups refuses a TCP congestion
// control with EINVAL. It needs root and struct_ops links, from Linux 6.4.
func TestMapAttachCgroupOpts(t *testing.T) {
	lockStructOps(t)
	requireStructOpsLink(t)
	cgroup := openCgroupV2Root(t)
	obj := loadObject(t, structOpsLinkObject)

	link, err := obj.Map(linkCC).AttachCgroupOpts(cgroup, nil)
	if kernelStructHasMember(t, "bpf_struct_ops", "cgroup_atype") {
		if link != nil {
			link.Destroy()
		}
		checkCoreErrno(t, "AttachCgroupOpts of a TCP congestion control", err, syscall.EINVAL)
		return
	}
	if err != nil {
		t.Fatalf("AttachCgroupOpts: %v", err)
	}
	if link.FD() < 0 || !ccListed(t, linkCC) {
		t.Errorf("after AttachCgroupOpts: link FD %d, %s listed %v", link.FD(), linkCC, ccListed(t, linkCC))
	}
	if got := fdinfo(t, link.FD())["link_type"]; got != "struct_ops" {
		t.Errorf("link type %q, want struct_ops", got)
	}
	link.Destroy()
	if link.FD() != -1 || ccListed(t, linkCC) {
		t.Errorf("after Destroy: link FD %d, %s listed %v", link.FD(), linkCC, ccListed(t, linkCC))
	}
}

// TestLinkUpdateMap registers gobpfgo_cc_link of struct_ops_link.bpf.o
// through a link and points the link at gobpfgo_cc_link2 and back with
// Link.UpdateMap: the link's fdinfo names each map in turn, and the
// congestion control, which both maps register, stays listed. An update to
// the .bss map, to a nil Map and of the destroyed link is the core EINVAL,
// and an update to a map of a closed Object ErrClosed. It needs root and
// struct_ops links, from Linux 6.4.
func TestLinkUpdateMap(t *testing.T) {
	lockStructOps(t)
	requireStructOpsLink(t)
	obj, err := bpf.OpenFile(structOpsLinkObject, nil)
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	defer obj.Close()
	if err := obj.Load(); err != nil {
		skipIfNotPermitted(t, "bpf()", err)
		t.Fatalf("Load: %v", err)
	}
	first, second := obj.Map(linkCC), obj.Map("gobpfgo_cc_link2")

	link, err := first.AttachStructOps()
	if err != nil {
		t.Fatalf("AttachStructOps: %v", err)
	}
	defer link.Destroy()
	for _, m := range []*bpf.Map{second, first} {
		if err := link.UpdateMap(m); err != nil {
			t.Fatalf("UpdateMap to %s: %v", m.Name(), err)
		}
		got, want := fdinfo(t, link.FD())["map_id"], fdinfo(t, m.FD())["map_id"]
		if got == "" || got != want {
			t.Errorf("after UpdateMap to %s: link map id %q, want %q", m.Name(), got, want)
		}
		if !ccListed(t, linkCC) {
			t.Errorf("after UpdateMap to %s: %s is not listed", m.Name(), linkCC)
		}
	}
	checkCoreErrno(t, "UpdateMap to .bss", link.UpdateMap(obj.Map("struct_o.bss")), syscall.EINVAL)
	checkCoreErrno(t, "UpdateMap to a nil Map", link.UpdateMap(nil), syscall.EINVAL)

	link.Destroy()
	if ccListed(t, linkCC) {
		t.Errorf("%s is listed after Destroy", linkCC)
	}
	checkCoreErrno(t, "UpdateMap of a destroyed link", link.UpdateMap(second), syscall.EINVAL)
	obj.Close()
	if err := link.UpdateMap(second); !errors.Is(err, bpf.ErrClosed) {
		t.Errorf("UpdateMap after Close = %v, want ErrClosed", err)
	}
}
