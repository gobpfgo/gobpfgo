// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

// The struct-ops-attach fixtures: one from a kernel that does not attach
// struct_ops to cgroups, and one from a kernel with bpf_tcp_ops, which
// does.
const (
	structOpsAttachFixture       = "struct-ops-attach.json"
	structOpsAttachCgroupFixture = "struct-ops-attach-cgroup.json"
)

// The objects of the struct-ops-attach scenario.
const (
	structOpsLinkObject    = "struct_ops_link.bpf.o"
	structOpsMapObject     = "struct_ops.bpf.o"
	structOpsMissingObject = "struct_ops_missing.bpf.o"
	structOpsTCPOpsObject  = "struct_ops_tcp_ops.bpf.o"
)

// structOpsAttachOracle is the output of the struct-ops-attach scenario:
// the steps of the update, the cgroup attach and the bpf_tcp_ops maps, and
// the errno of the bpf_tcp_ops object's load.
type structOpsAttachOracle struct {
	Kernel          string   `json:"kernel"`
	Update          []saStep `json:"update"`
	Cgroup          []saStep `json:"cgroup"`
	TCPOpsLoadErrno int32    `json:"tcp_ops_load_errno"`
	TCPOps          []saStep `json:"tcp_ops"`
}

// saStep is a step of the scenario: its errno, the warning libbpf printed,
// the map the step's link names and whether its cgroup is the scenario's,
// and the fixtures' congestion controls the kernel lists afterwards. A
// connect step has the connects each bpf_tcp_ops map's program counted
// instead.
type saStep struct {
	Step         string   `json:"step"`
	Errno        int32    `json:"errno"`
	Warning      string   `json:"warning"`
	LinkMap      string   `json:"link_map"`
	InCgroup     bool     `json:"in_cgroup"`
	CCs          []string `json:"ccs"`
	ConnectCalls []uint64 `json:"connect_calls"`
}

// readStructOpsAttachOracle reads the fixture name.
func readStructOpsAttachOracle(t *testing.T, name string) structOpsAttachOracle {
	t.Helper()

	var f structOpsAttachOracle
	readOracleJSON(t, name, &f)
	if len(f.Update) == 0 || len(f.Cgroup) == 0 {
		t.Fatalf("%s has no update or cgroup steps", name)
	}
	return f
}

// oracleStep returns the step of steps named name.
func oracleStep(t *testing.T, steps []saStep, name string) saStep {
	t.Helper()

	for _, s := range steps {
		if s.Step == name {
			return s
		}
	}
	t.Fatalf("no step %q in the fixture", name)
	return saStep{}
}

// failedLoadMap returns gobpfgo_cc_bad of struct_ops_missing.bpf.o after
// the load of the object failed, which leaves the map without a
// descriptor: with privileges the kernel lacks a member it sets, without
// them bpf() is refused.
func failedLoadMap(t *testing.T) *BpfMap {
	t.Helper()

	obj := openProg(t, structOpsMissingObject)
	if err := BpfObjectLoad(obj); err == nil {
		t.Fatalf("%s loaded", structOpsMissingObject)
	}
	return findMap(t, obj, "gobpfgo_cc_bad")
}

// findMap returns the map name of obj or fails the test.
func findMap(t *testing.T, obj *BpfObject, name string) *BpfMap {
	t.Helper()

	m := BpfObjectFindMapByName(obj, name)
	if m == nil {
		t.Fatalf("map %s not found", name)
	}
	return m
}

// saRefusal is the errno and the warning, from the error's Log, of a call
// refused before any system call.
func saRefusal(name string, err error) saStep {
	return saStep{Step: name, Errno: errno32(err), Warning: errorLog(err)}
}

// TestBpfMapAttachCgroupOptsRefusals runs the refusals of the cgroup steps
// of the struct-ops-attach scenario that need no kernel, on objects that
// are only open or failed to load, so they run on every kernel and without
// privileges: a map that is not struct_ops, a map without a descriptor, a
// map without BPF_F_LINK and options with both relative descriptor and id.
// It compares each errno and warning with libbpf's, and checks the op and
// that a nil map is EINVAL too.
func TestBpfMapAttachCgroupOptsRefusals(t *testing.T) {
	want := readStructOpsAttachOracle(t, structOpsAttachFixture).Cgroup
	linkObj := openProg(t, structOpsLinkObject)
	mapObj := openProg(t, structOpsMapObject)
	ccLink := findMap(t, linkObj, "gobpfgo_cc_link")

	for _, c := range []struct {
		step string
		m    *BpfMap
		opts *BpfCgroupOpts
	}{
		{"attach a map that is not struct_ops", findMap(t, linkObj, "struct_o.bss"), nil},
		{"attach a map without a descriptor", failedLoadMap(t), nil},
		{"attach a map without BPF_F_LINK", findMap(t, mapObj, "gobpfgo_cc"), nil},
		{"attach with relative_fd and relative_id", ccLink, &BpfCgroupOpts{RelativeFD: 1, RelativeID: 1}},
	} {
		t.Run(c.step, func(t *testing.T) {
			link, err := BpfMapAttachCgroupOpts(c.m, 0, c.opts)
			checkAttachError(t, link, err, "bpf_map__attach_cgroup_opts", unix.EINVAL)
			w := oracleStep(t, want, c.step)
			compareOracle(t, c.step, saRefusal(c.step, err), saStep{Step: w.Step, Errno: w.Errno, Warning: w.Warning})
		})
	}

	link, err := BpfMapAttachCgroupOpts(nil, 0, nil)
	checkAttachError(t, link, err, "bpf_map__attach_cgroup_opts", unix.EINVAL)
}

// TestBpfLinkUpdateMapRefusals runs the refusals of BpfLinkUpdateMap that
// need no kernel. The map is checked before the link, as in libbpf, so a
// map that is not struct_ops and a map without a descriptor are refused
// with libbpf's errno and warning from the update steps of the
// struct-ops-attach scenario even with a nil link. With a struct_ops map
// that only has its placeholder descriptor, every link that is not a
// BPF_STRUCT_OPS link of a struct_ops map is EINVAL before any system call:
// nil, a link without struct_ops state such as a program's or one
// BpfLinkOpen opened, the link of a map registered without BPF_F_LINK, and
// a detached or destroyed link. A nil map is EINVAL too.
func TestBpfLinkUpdateMapRefusals(t *testing.T) {
	want := readStructOpsAttachOracle(t, structOpsAttachFixture).Update
	linkObj := openProg(t, structOpsLinkObject)
	ccLink := findMap(t, linkObj, "gobpfgo_cc_link2")

	for _, c := range []struct {
		step string
		m    *BpfMap
	}{
		{"update to a map that is not struct_ops", findMap(t, linkObj, "struct_o.bss")},
		{"update to a map without a descriptor", failedLoadMap(t)},
	} {
		t.Run(c.step, func(t *testing.T) {
			err := BpfLinkUpdateMap(nil, c.m)
			checkUpdateMapError(t, err, unix.EINVAL)
			w := oracleStep(t, want, c.step)
			compareOracle(t, c.step, saRefusal(c.step, err), saStep{Step: w.Step, Errno: w.Errno, Warning: w.Warning})
		})
	}

	for name, link := range map[string]*BpfLink{
		"nil link":                     nil,
		"program link":                 {fd: 0, perfFD: -1},
		"link of a map without a link": {fd: 0, perfFD: -1, structOps: &structOpsLink{mapFD: -1}},
		"detached struct_ops link":     {fd: -1, perfFD: -1, structOps: &structOpsLink{mapFD: 0}, detached: true},
		"destroyed struct_ops link":    {fd: -1, perfFD: -1, structOps: &structOpsLink{mapFD: 0}, detached: true, destroyed: true},
	} {
		t.Run(name, func(t *testing.T) {
			err := BpfLinkUpdateMap(link, ccLink)
			checkUpdateMapError(t, err, unix.EINVAL)
			if errorLog(err) != "" {
				t.Errorf("log %q, want none", errorLog(err))
			}
		})
	}

	link := &BpfLink{fd: 0, perfFD: -1, structOps: &structOpsLink{mapFD: 0}}
	checkUpdateMapError(t, BpfLinkUpdateMap(link, nil), unix.EINVAL)
}

// checkUpdateMapError requires err to be a bpf_link__update_map error with
// errno.
func checkUpdateMapError(t *testing.T, err error, errno unix.Errno) {
	t.Helper()

	var e *Error
	if !errors.As(err, &e) || e.Op != "bpf_link__update_map" || e.Errno != errno {
		t.Fatalf("update error = %#v, want op bpf_link__update_map and %v", err, errno)
	}
}
