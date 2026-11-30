// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"encoding/binary"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// The root tests in this file replay the struct-ops-attach scenario: they
// run its steps through the port in the oracle's order and compare each
// step with libbpf's. They need struct_ops links, from Linux 6.4.

// saCCPrefix starts the names of the fixtures' congestion controls.
const saCCPrefix = "gobpfgo_"

// saReplay holds the scenario's objects and cgroup while a test replays its
// steps.
type saReplay struct {
	t               *testing.T
	linkObj         *BpfObject
	mapObj          *BpfObject
	missingObj      *BpfObject
	tcpOpsObj       *BpfObject
	tcpOpsLoadErrno int32
	cgroup          testCgroup
}

// newSAReplay loads the scenario's objects, makes its cgroup and returns
// the replay with the fixture of the running kernel: the one from a kernel
// that attaches struct_ops to cgroups when this kernel does, the other
// otherwise. It skips the test on a kernel without struct_ops links for TCP
// congestion controls. When the test ends it unregisters what a failed step
// may have left registered through the value of a map without BPF_F_LINK.
func newSAReplay(t *testing.T) (*saReplay, structOpsAttachOracle) {
	t.Helper()

	requireTCPStructOps(t)
	requireStructOpsLink(t)
	name := structOpsAttachFixture
	if kernelHasCgroupStructOps(t) {
		name = structOpsAttachCgroupFixture
	}
	want := readStructOpsAttachOracle(t, name)

	r := &saReplay{t: t, cgroup: makeTestCgroup(t)}
	for _, cc := range []string{"gobpfgo_cc", "gobpfgo_cc_fl", "gobpfgo_cc_link"} {
		requireCCUnregistered(t, cc)
	}
	r.linkObj = r.load(structOpsLinkObject)
	r.mapObj = r.load(structOpsMapObject)
	r.missingObj = openProg(t, structOpsMissingObject)
	if err := BpfObjectLoad(r.missingObj); err == nil {
		t.Fatalf("%s loaded", structOpsMissingObject)
	}
	r.tcpOpsObj = openProg(t, structOpsTCPOpsObject)
	r.tcpOpsLoadErrno = errno32(BpfObjectLoad(r.tcpOpsObj))
	t.Cleanup(r.unregisterLeftovers)
	return r, want
}

// unregisterLeftovers deletes the value of each map of struct_ops.bpf.o
// whose congestion control the kernel still lists: a registration without
// a link outlives the process and would fail later runs.
func (r *saReplay) unregisterLeftovers() {
	for _, cc := range []string{"gobpfgo_cc", "gobpfgo_cc_fl"} {
		if ccRegistered(r.t, cc) {
			_ = BpfMapDeleteElem(findMap(r.t, r.mapObj, cc), make([]byte, internalMapKeySize), 0)
		}
	}
}

// kernelHasCgroupStructOps reports whether the running kernel attaches
// struct_ops maps to cgroups, which Linux 7.4 added with the cgroup attach
// type of struct bpf_struct_ops.
func kernelHasCgroupStructOps(t *testing.T) bool {
	t.Helper()

	return kernelStructHasMember(t, "bpf_struct_ops", "cgroup_atype")
}

// load opens and loads name until the test ends.
func (r *saReplay) load(name string) *BpfObject {
	r.t.Helper()

	obj := loadTestObject(r.t, progsDir+"/"+name)
	r.t.Cleanup(func() { BpfObjectClose(obj) })
	return obj
}

// keep destroys link, if any, when the test ends, so a failed step leaves
// nothing registered.
func (r *saReplay) keep(link *BpfLink) *BpfLink {
	if link != nil {
		r.t.Cleanup(func() { BpfLinkDestroy(link) })
	}
	return link
}

// step records a step as the oracle prints it: the errno and the libbpf
// warning of err, the map link names and whether its cgroup is the test's,
// and the fixtures' congestion controls the kernel lists.
func (r *saReplay) step(name string, err error, link *BpfLink) saStep {
	r.t.Helper()

	s := saStep{Step: name, Errno: errno32(err), Warning: errorLog(err)}
	s.LinkMap, s.InCgroup = r.linkMap(link)
	s.CCs = fixtureCCs(r.t)
	return s
}

// linkMap returns the map of the scenario's objects a BPF_STRUCT_OPS link
// names in its fdinfo, and whether the link's cgroup is the test's. A link
// the kernel detached names no map, and the link of a map registered
// without a BPF link has the map's descriptor, whose fdinfo names no link
// type: both return "".
func (r *saReplay) linkMap(link *BpfLink) (string, bool) {
	r.t.Helper()

	if link == nil || BpfLinkFD(link) < 0 {
		return "", false
	}
	info := fdinfo(r.t, BpfLinkFD(link))
	if info["link_type"] != "struct_ops" || info["map_id"] == "" {
		return "", false
	}
	id, err := strconv.ParseUint(info["map_id"], 10, 32)
	if err != nil {
		r.t.Fatalf("link map_id %q: %v", info["map_id"], err)
	}
	for _, obj := range []*BpfObject{r.linkObj, r.tcpOpsObj} {
		if obj == nil {
			continue
		}
		for _, m := range obj.maps {
			if mi, err := sys.MapInfoByFD(m.fd); err == nil && uint64(mi.ID) == id {
				return m.name, info["cgroup_id"] == strconv.FormatUint(r.cgroup.id, 10)
			}
		}
	}
	return "", false
}

// fixtureCCs returns the fixtures' congestion controls the kernel lists,
// sorted.
func fixtureCCs(t *testing.T) []string {
	t.Helper()

	data, err := os.ReadFile(tcpCAList)
	if err != nil {
		t.Fatalf("read %s: %v", tcpCAList, err)
	}
	ccs := []string{}
	for _, name := range strings.Fields(string(data)) {
		if strings.HasPrefix(name, saCCPrefix) {
			ccs = append(ccs, name)
		}
	}
	slices.Sort(ccs)
	return ccs
}

// update updates link to the map name of obj and records the step.
func (r *saReplay) update(name string, link *BpfLink, obj *BpfObject, m string) saStep {
	r.t.Helper()

	return r.step(name, BpfLinkUpdateMap(link, findMap(r.t, obj, m)), link)
}

// destroy detaches and destroys link and records the step with no link
// left; BpfLinkDestroy has no error of its own.
func (r *saReplay) destroy(name string, link *BpfLink) saStep {
	r.t.Helper()

	err := BpfLinkDetach(link)
	BpfLinkDestroy(link)
	return r.step(name, err, nil)
}

// cgroupAttach attaches the map name of obj to the cgroup descriptor fd
// with opts and records the step. It returns the link, or nil.
func (r *saReplay) cgroupAttach(steps *[]saStep, name string, obj *BpfObject, m string, fd int, opts *BpfCgroupOpts) *BpfLink {
	r.t.Helper()

	link, err := BpfMapAttachCgroupOpts(findMap(r.t, obj, m), fd, opts)
	*steps = append(*steps, r.step(name, err, r.keep(link)))
	return link
}

// TestStructOpsAttachOracleUpdate replays the update steps of the
// struct-ops-attach scenario: BpfLinkUpdateMap swaps the link of
// gobpfgo_cc_link to gobpfgo_cc_link2 and back, which the link's map id
// shows, and refuses a map that is not struct_ops, one without a
// descriptor and one without BPF_F_LINK, which the value write registers
// first, the link of a map registered without a link and a link the kernel
// detached. libbpf's bpf_link__detach detaches the link in the kernel and
// keeps its descriptor, which BpfLinkDetach closes (DEVIATIONS 17), so the
// replay detaches with BPF_LINK_DETACH itself; the kernel detaches
// struct_ops links from Linux 6.11.
func TestStructOpsAttachOracleUpdate(t *testing.T) {
	lockStructOps(t)
	r, want := newSAReplay(t)
	if !kernelFuncHas(t, "bpf_struct_ops_map_link_detach") {
		t.Skipf("kernel %s cannot detach struct_ops links, which Linux 6.11 added", kernelRelease(t))
	}
	var got []saStep

	link, err := BpfMapAttachStructOps(findMap(t, r.linkObj, "gobpfgo_cc_link"))
	got = append(got, r.step("attach gobpfgo_cc_link", err, r.keep(link)))
	if link == nil {
		compareOracle(t, "update", got, want.Update)
		return
	}
	got = append(got,
		r.update("update to gobpfgo_cc_link2", link, r.linkObj, "gobpfgo_cc_link2"),
		r.update("update to gobpfgo_cc_link", link, r.linkObj, "gobpfgo_cc_link"),
		r.update("update to a map that is not struct_ops", link, r.linkObj, "struct_o.bss"),
		r.update("update to a map without a descriptor", link, r.missingObj, "gobpfgo_cc_bad"),
		r.update("update to a map without BPF_F_LINK", link, r.mapObj, "gobpfgo_cc_fl"),
		r.step("delete the value of gobpfgo_cc_fl", r.unregisterFl(), link),
	)

	reg, err := BpfMapAttachStructOps(findMap(t, r.mapObj, "gobpfgo_cc"))
	got = append(got, r.step("attach gobpfgo_cc without a link", err, r.keep(reg)))
	if reg != nil {
		got = append(got,
			r.update("update the link of a map without BPF_F_LINK", reg, r.linkObj, "gobpfgo_cc_link2"),
			r.destroy("destroy the link of gobpfgo_cc", reg),
		)
	}

	got = append(got,
		r.step("detach the link in the kernel", sys.LinkDetach(BpfLinkFD(link)), link),
		r.update("update the detached link", link, r.linkObj, "gobpfgo_cc_link2"),
		r.destroy("destroy the link", link),
	)
	compareOracle(t, "update", got, want.Update)
}

// unregisterFl deletes the value of gobpfgo_cc_fl, which unregisters it
// once a write registered it, and returns the delete's error, as the
// oracle's step does.
func (r *saReplay) unregisterFl() error {
	return BpfMapDeleteElem(findMap(r.t, r.mapObj, "gobpfgo_cc_fl"), make([]byte, internalMapKeySize), 0)
}

// TestStructOpsAttachOracleCgroup replays the cgroup steps of the
// struct-ops-attach scenario: the refusals before any system call, then
// gobpfgo_cc_link, a TCP congestion control, to the test's cgroup and to
// descriptor -1. A kernel that attaches struct_ops to cgroups refuses both
// with EINVAL, because the type does not attach to cgroups; an older kernel
// ignores the target and registers the congestion control for the whole
// system, for libbpf as for the port.
func TestStructOpsAttachOracleCgroup(t *testing.T) {
	lockStructOps(t)
	r, want := newSAReplay(t)
	got := []saStep{}

	r.cgroupAttach(&got, "attach a map that is not struct_ops", r.linkObj, "struct_o.bss", r.cgroup.fd, nil)
	r.cgroupAttach(&got, "attach a map without a descriptor", r.missingObj, "gobpfgo_cc_bad", r.cgroup.fd, nil)
	r.cgroupAttach(&got, "attach a map without BPF_F_LINK", r.mapObj, "gobpfgo_cc", r.cgroup.fd, nil)
	r.cgroupAttach(&got, "attach with relative_fd and relative_id", r.linkObj, "gobpfgo_cc_link", r.cgroup.fd, &BpfCgroupOpts{RelativeFD: 1, RelativeID: 1})

	for _, c := range []struct {
		name string
		fd   int
	}{
		{"attach gobpfgo_cc_link to the cgroup", r.cgroup.fd},
		{"attach gobpfgo_cc_link to descriptor -1", -1},
	} {
		if link := r.cgroupAttach(&got, c.name, r.linkObj, "gobpfgo_cc_link", c.fd, nil); link != nil {
			got = append(got, r.destroy("destroy the link of gobpfgo_cc_link", link))
		}
	}
	compareOracle(t, "cgroup", got, want.Cgroup)
}

// TestStructOpsAttachOracleTCPOps replays the bpf_tcp_ops steps of the
// struct-ops-attach scenario, on a kernel that attaches struct_ops to
// cgroups and has bpf_tcp_ops: BpfMapAttachStructOps refuses the type,
// which needs a cgroup; BpfMapAttachCgroupOpts links gobpfgo_tcp_ops to the
// test's cgroup, where a connect from a process of the cgroup runs its
// program; BpfLinkUpdateMap swaps the cgroup link to gobpfgo_tcp_ops2,
// whose program then counts the connect, and back, and refuses a map of
// another type; a second link placed before the first by its id runs too;
// a stale revision and descriptor -1 are refused; and after the destroy no
// program counts a connect. On other kernels it compares the load's ESRCH
// and skips.
func TestStructOpsAttachOracleTCPOps(t *testing.T) {
	r, want := newSAReplay(t)
	if got := r.tcpOpsLoadErrno; got != want.TCPOpsLoadErrno {
		t.Fatalf("load %s: errno %d, libbpf %d", structOpsTCPOpsObject, got, want.TCPOpsLoadErrno)
	}
	if r.tcpOpsLoadErrno != 0 {
		t.Skipf("kernel %s attaches no struct_ops to cgroups and has no bpf_tcp_ops, which Linux 7.4 added: the load fails with errno %d as libbpf's", kernelRelease(t), r.tcpOpsLoadErrno)
	}
	got := []saStep{}

	link, err := BpfMapAttachStructOps(findMap(t, r.tcpOpsObj, "gobpfgo_tcp_ops"))
	got = append(got, r.step("attach gobpfgo_tcp_ops without a cgroup", err, r.keep(link)))
	if link != nil {
		got = append(got, r.destroy("destroy the link of gobpfgo_tcp_ops", link))
	}

	first := r.cgroupAttach(&got, "attach gobpfgo_tcp_ops to the cgroup", r.tcpOpsObj, "gobpfgo_tcp_ops", r.cgroup.fd, nil)
	if first == nil {
		compareOracle(t, "tcp_ops", got, want.TCPOps)
		return
	}
	got = append(got,
		r.connect(),
		r.update("update to gobpfgo_tcp_ops2", first, r.tcpOpsObj, "gobpfgo_tcp_ops2"),
		r.connect(),
		r.update("update to gobpfgo_tcp_ops", first, r.tcpOpsObj, "gobpfgo_tcp_ops"),
		r.update("update to a map of another type", first, r.linkObj, "gobpfgo_cc_link2"),
	)

	before := &BpfCgroupOpts{Flags: BPF_F_BEFORE | BPF_F_LINK, RelativeID: linkID(t, first)}
	second := r.cgroupAttach(&got, "attach gobpfgo_tcp_ops2 before the first link", r.tcpOpsObj, "gobpfgo_tcp_ops2", r.cgroup.fd, before)
	got = append(got, r.connect())
	r.cgroupAttach(&got, "attach with a stale revision", r.tcpOpsObj, "gobpfgo_tcp_ops2", r.cgroup.fd, &BpfCgroupOpts{ExpectedRevision: ^uint64(0)})
	r.cgroupAttach(&got, "attach gobpfgo_tcp_ops to descriptor -1", r.tcpOpsObj, "gobpfgo_tcp_ops", -1, nil)
	if second != nil {
		got = append(got, r.destroy("destroy the second link", second))
	}
	got = append(got, r.destroy("destroy the first link", first), r.connect())
	compareOracle(t, "tcp_ops", got, want.TCPOps)
}

// connect connects from the test's cgroup and records the step with the
// connects each bpf_tcp_ops map's program counted in .bss.
func (r *saReplay) connect() saStep {
	r.t.Helper()

	s := saStep{Step: "connect from the cgroup", ConnectCalls: make([]uint64, 2)}
	if err := connectFromCgroup(r.cgroup.fd); err != nil {
		r.t.Logf("connect from the cgroup: %v", err)
		s.Errno = int32(unix.EIO)
		return s
	}
	value := make([]byte, 16)
	err := BpfMapLookupElem(findMap(r.t, r.tcpOpsObj, "struct_o.bss"), make([]byte, internalMapKeySize), value, 0)
	s.Errno = errno32(err)
	for i := range s.ConnectCalls {
		s.ConnectCalls[i] = binary.NativeEndian.Uint64(value[i*8:])
	}
	return s
}

// TestBpfLinkUpdateMapLinks checks that BpfLinkUpdateMap refuses, with
// EINVAL before any system call, the links it cannot update: a cgroup
// program's link, a struct_ops link BpfLinkOpen reopened from its pin, which
// knows no map, and a struct_ops link after BpfLinkDetach and after
// BpfLinkDestroy. libbpf takes any link for a struct_ops link (DEVIATIONS
// 50). The refusals pass gobpfgo_cc, a map without BPF_F_LINK, whose value
// write would register it, so the kernel not listing it shows that no
// refusal wrote the value. A later update of the live link works.
func TestBpfLinkUpdateMapLinks(t *testing.T) {
	requireTCPStructOps(t)
	requireStructOpsLink(t)
	for _, cc := range []string{"gobpfgo_cc", "gobpfgo_cc_link"} {
		requireCCUnregistered(t, cc)
	}
	cgroup := makeTestCgroup(t)
	obj := loadTestObject(t, progsDir+"/"+structOpsLinkObject)
	t.Cleanup(func() { BpfObjectClose(obj) })
	mapObj := loadTestObject(t, progsDir+"/"+structOpsMapObject)
	t.Cleanup(func() { BpfObjectClose(mapObj) })
	cgroupObj := loadTestObject(t, progsDir+"/cgroup.bpf.o")
	t.Cleanup(func() { BpfObjectClose(cgroupObj) })
	m, m2 := findMap(t, obj, "gobpfgo_cc_link"), findMap(t, obj, "gobpfgo_cc_link2")
	unlinked := findMap(t, mapObj, "gobpfgo_cc")
	t.Cleanup(func() {
		if ccRegistered(t, "gobpfgo_cc") {
			_ = BpfMapDeleteElem(unlinked, make([]byte, internalMapKeySize), 0)
		}
	})

	progLink, err := BpfProgramAttachCgroup(findProgram(t, cgroupObj, "cgroup_skb"), cgroup.fd)
	mustSucceed(t, "attach cgroup_skb", err)
	t.Cleanup(func() { BpfLinkDestroy(progLink) })
	link, err := BpfMapAttachStructOps(m)
	mustSucceed(t, "attach gobpfgo_cc_link", err)
	t.Cleanup(func() { BpfLinkDestroy(link) })
	reopened := reopenPinnedLink(t, link)

	refuse := func(what string, l *BpfLink) {
		t.Helper()
		checkUpdateMapError(t, BpfLinkUpdateMap(l, unlinked), unix.EINVAL)
		if ccRegistered(t, "gobpfgo_cc") {
			t.Errorf("the update of the %s wrote the value of gobpfgo_cc", what)
		}
	}
	refuse("cgroup program link", progLink)
	refuse("reopened struct_ops link", reopened)
	if got, _ := (&saReplay{t: t, linkObj: obj}).linkMap(link); got != "gobpfgo_cc_link" {
		t.Errorf("after the refusals the link names %q, want gobpfgo_cc_link", got)
	}
	BpfLinkDestroy(reopened)
	mustSucceed(t, "update the live link", BpfLinkUpdateMap(link, m2))

	mustSucceed(t, "detach", BpfLinkDetach(link))
	refuse("detached link", link)
	BpfLinkDestroy(link)
	refuse("destroyed link", link)
	if ccRegistered(t, "gobpfgo_cc_link") {
		t.Errorf("gobpfgo_cc_link is registered after the detach")
	}
}

// reopenPinnedLink pins link in a bpffs directory, opens the pin with
// BpfLinkOpen and removes the pin and the directory again, so the returned
// link, which the test destroys, is the only other holder of the kernel
// link.
func reopenPinnedLink(t *testing.T, link *BpfLink) *BpfLink {
	t.Helper()

	dir := bpffsTempDir(t, "gobpfgo-update-map-")
	defer os.Remove(dir)
	mustSucceed(t, "pin the link", BpfLinkPin(link, dir+"/link"))
	defer func() { mustSucceed(t, "unpin the link", BpfLinkUnpin(link)) }()
	reopened, err := BpfLinkOpen(dir + "/link")
	mustSucceed(t, "open the pinned link", err)
	t.Cleanup(func() { BpfLinkDestroy(reopened) })
	return reopened
}
