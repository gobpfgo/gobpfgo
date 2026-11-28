// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestSecDefUprobeMulti(t *testing.T) {
	tests := []struct {
		section    string
		progType   BpfProgType
		attachType BpfAttachType
		flags      uint32
		ok         bool
	}{
		{"uprobe.multi", BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_MULTI, 0, true},
		{"uprobe.multi/path:func", BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_MULTI, 0, true},
		{"uprobe.multi.s", BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_MULTI, BPF_F_SLEEPABLE, true},
		{"uretprobe.multi", BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_MULTI, 0, true},
		{"uprobe.session", BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_SESSION, 0, true},
		{"uprobe.session.s/path", BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_SESSION, BPF_F_SLEEPABLE, true},
		{"uprobe/path:func", BPF_PROG_TYPE_KPROBE, BPF_ATTACH_TYPE_UNSPEC, 0, true},
		{"uprobe", BPF_PROG_TYPE_KPROBE, BPF_ATTACH_TYPE_UNSPEC, 0, true},
		{"not-a-section", 0, 0, 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.section, func(t *testing.T) {
			def, ok := findSecDef(tt.section)
			if ok != tt.ok {
				t.Fatalf("findSecDef(%q) ok = %v, want %v", tt.section, ok, tt.ok)
			}
			if !ok {
				return
			}
			if def.progType != tt.progType || def.attachType != tt.attachType || def.progFlags != tt.flags {
				t.Fatalf("findSecDef(%q) = %+v, want type %v attach %v flags %#x",
					tt.section, def, tt.progType, tt.attachType, tt.flags)
			}
		})
	}
}

// TestSecDefMatches checks each of libbpf's three section rules on a
// definition of its own: a name ending in '/' matches as a prefix, a name
// ending in '+' matches the bare name or the name followed by '/', and any
// other name matches exactly. It also checks the target each rule leaves
// and whether the section is bare.
func TestSecDefMatches(t *testing.T) {
	tests := []struct {
		sec, section string
		match        bool
		target       string
		bare         bool
	}{
		{"custom/", "custom/", true, "", false},
		{"custom/", "custom/x/y", true, "x/y", false},
		{"custom/", "custom", false, "", false},
		{"custom/", "customx/y", false, "", false},
		{"custom/", "x/custom/", false, "", false},

		{"kprobe+", "kprobe", true, "", true},
		{"kprobe+", "kprobe/", true, "", false},
		{"kprobe+", "kprobe/do_sys_openat2", true, "do_sys_openat2", false},
		{"kprobe+", "kprobe/a/b", true, "a/b", false},
		{"kprobe+", "kprobe.multi", false, "", false},
		{"kprobe+", "kprobe.multi/f", false, "", false},
		{"kprobe+", "kprobex", false, "", false},
		{"kprobe+", "kprob", false, "", false},
		{"kprobe+", "xkprobe", false, "", false},
		{"kprobe+", "", false, "", false},

		{"tcx/ingress", "tcx/ingress", true, "", false},
		{"tcx/ingress", "tcx/ingress/x", false, "", false},
		{"tcx/ingress", "tcx/ingressx", false, "", false},
		{"tcx/ingress", "tcx/ingres", false, "", false},
		{"tcx/ingress", "tcx", false, "", false},
	}
	for _, tt := range tests {
		d := secDef{sec: tt.sec}
		if got := d.matches(tt.section); got != tt.match {
			t.Errorf("%q matches %q = %v, want %v", tt.sec, tt.section, got, tt.match)
		}
		if !tt.match {
			continue
		}
		if target, bare := d.target(tt.section); target != tt.target || bare != tt.bare {
			t.Errorf("%q target of %q = %q, bare %v; want %q, %v", tt.sec, tt.section, target, bare, tt.target, tt.bare)
		}
	}
}

// TestFindSecDefFirstMatch checks that the first definition in table order
// wins when several match. libbpf's own entries never overlap, so the test
// uses a table of its own. It replaces the package table, so it must not
// run in parallel.
func TestFindSecDefFirstMatch(t *testing.T) {
	saved := secDefs
	t.Cleanup(func() { secDefs = saved })
	secDefs = []secDef{
		{sec: "a/", progType: BPF_PROG_TYPE_KPROBE},
		{sec: "a+", progType: BPF_PROG_TYPE_TRACEPOINT},
		{sec: "a/b", progType: BPF_PROG_TYPE_XDP},
	}

	tests := []struct {
		section string
		want    BpfProgType
	}{
		{"a/b", BPF_PROG_TYPE_KPROBE},
		{"a/x", BPF_PROG_TYPE_KPROBE},
		{"a", BPF_PROG_TYPE_TRACEPOINT},
	}
	for _, tt := range tests {
		def, ok := findSecDef(tt.section)
		if !ok || def.progType != tt.want {
			t.Errorf("findSecDef(%q) = %+v, %v; want type %v", tt.section, def, ok, tt.want)
		}
	}
	if def, ok := findSecDef("ab"); ok {
		t.Errorf("findSecDef(%q) = %+v, want no definition", "ab", def)
	}
}

// TestSecDefsReachable checks that every entry of the table is the first
// match for its own sections: the name for an exact entry, and the bare name
// and the name with a target for a '+' entry. An entry that an earlier one
// shadowed would fail, as would two entries with the same name.
func TestSecDefsReachable(t *testing.T) {
	for _, d := range secDefs {
		for _, section := range secDefSections(d) {
			got, ok := findSecDef(section)
			if !ok || got.sec != d.sec {
				t.Errorf("findSecDef(%q) = %q, %v; want %q", section, got.sec, ok, d.sec)
			}
		}
	}
}

// secDefSections returns sections that d matches: its name, for a '+'
// entry without the '+' and with a target as well.
func secDefSections(d secDef) []string {
	base, plus := strings.CutSuffix(d.sec, "+")
	if !plus {
		return []string{d.sec}
	}
	return []string{base, base + "/target"}
}

// secFixture is the sec scenario fixture: what libbpf's section table gives
// each program of sec_def.bpf.o at open.
type secFixture struct {
	Object   string `json:"object"`
	Programs []struct {
		Name               string `json:"name"`
		Section            string `json:"section"`
		Type               uint32 `json:"type"`
		ExpectedAttachType uint32 `json:"expected_attach_type"`
		Sleepable          bool   `json:"sleepable"`
	} `json:"programs"`
}

func loadSecFixture(t *testing.T) secFixture {
	t.Helper()

	data, err := os.ReadFile("../testdata/oracle/sec.json")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	var f secFixture
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatalf("parse fixture: %v", err)
	}
	return f
}

// TestOpenSecDefObject opens sec_def.bpf.o and compares every program's
// section, type, expected attach type and sleepable flag with libbpf's. The
// object covers bare and targeted '+' sections, '+' and exact names with
// more after them, which have no definition and stay
// BPF_PROG_TYPE_UNSPEC, and the tc, tcx, netkit, netfilter and tracing
// multi definitions.
func TestOpenSecDefObject(t *testing.T) {
	f := loadSecFixture(t)
	obj := openProg(t, f.Object)

	prog := BpfObjectNextProgram(obj, nil)
	for i, want := range f.Programs {
		if prog == nil {
			t.Fatalf("object has %d programs, fixture %d", i, len(f.Programs))
		}
		if prog.name != want.Name || prog.sectionName != want.Section {
			t.Fatalf("program %d is %s in %q, want %s in %q", i, prog.name, prog.sectionName, want.Name, want.Section)
		}
		sleepable := prog.progFlags&BPF_F_SLEEPABLE != 0
		if uint32(prog.progType) != want.Type || uint32(prog.expectedAttachType) != want.ExpectedAttachType || sleepable != want.Sleepable {
			t.Errorf("%q: type %d attach %d sleepable %v, want %d, %d, %v", want.Section,
				prog.progType, prog.expectedAttachType, sleepable, want.Type, want.ExpectedAttachType, want.Sleepable)
		}
		prog = BpfObjectNextProgram(obj, prog)
	}
	if prog != nil {
		t.Fatalf("extra program %s in %q", prog.name, prog.sectionName)
	}
}

// bareSectionAttach is how BpfProgramAttach treats a section: op is the
// operation of the error, and an errno of 0 means a kernel error from the
// attach function op names, for a program with a descriptor no process has.
type bareSectionAttach struct {
	section string
	op      string
	errno   unix.Errno
}

// bareSectionAttaches lists the bare form of every '+' entry and every
// exact entry. The trace, LSM and iterator attaches take their target from
// the load, so their bare sections attach; the others name nothing and
// return EOPNOTSUPP, as do the exact sections, which have no automatic
// attach, and the tracing multi sections until their attach is ported.
var bareSectionAttaches = func() []bareSectionAttach {
	var cases []bareSectionAttach
	add := func(op string, errno unix.Errno, sections ...string) {
		for _, s := range sections {
			cases = append(cases, bareSectionAttach{s, op, errno})
		}
	}
	add("bpf_program__attach", unix.EOPNOTSUPP,
		"kprobe", "uprobe", "uprobe.s", "kretprobe", "uretprobe", "uretprobe.s",
		"kprobe.multi", "kretprobe.multi", "kprobe.session",
		"uprobe.multi", "uretprobe.multi", "uprobe.session",
		"uprobe.multi.s", "uretprobe.multi.s", "uprobe.session.s",
		"ksyscall", "kretsyscall", "usdt", "usdt.s",
		"tracepoint", "tp", "tracepoint.s", "tp.s",
		"raw_tracepoint", "raw_tp", "raw_tracepoint.s", "raw_tp.s", "raw_tracepoint.w", "raw_tp.w",
		"fsession.multi", "fsession.multi.s", "fentry.multi", "fexit.multi", "fentry.multi.s", "fexit.multi.s",
		"tc/ingress", "tc/egress", "tcx/ingress", "tcx/egress", "tc", "classifier", "action",
		"netkit/primary", "netkit/peer", "xdp", "sk_msg", "flow_dissector",
		"cgroup_skb/ingress", "cgroup_skb/egress", "cgroup/skb", "netfilter")
	add("bpf_program__attach_trace", 0,
		"tp_btf", "tp_btf.s", "fentry", "fmod_ret", "fexit", "fentry.s", "fmod_ret.s", "fexit.s", "freplace")
	add("bpf_program__attach_lsm", 0, "lsm", "lsm.s")
	add("bpf_program__attach_iter", 0, "iter", "iter.s")
	return cases
}()

// TestBpfProgramAttachBareSections checks the automatic attach of every
// bare section and that the list covers every entry of the table.
func TestBpfProgramAttachBareSections(t *testing.T) {
	listed := make(map[string]bool)
	for _, tt := range bareSectionAttaches {
		listed[tt.section] = true
		t.Run(tt.section, func(t *testing.T) {
			checkSectionAttach(t, tt)
		})
	}
	for _, d := range secDefs {
		if section := secDefSections(d)[0]; !listed[section] {
			t.Errorf("bare section %q of %q has no expected attach", section, d.sec)
		}
	}
}

// TestBpfProgramAttachSectionsWithoutAttach checks that a section without a
// definition, and a tracing multi section with a target, return EOPNOTSUPP.
func TestBpfProgramAttachSectionsWithoutAttach(t *testing.T) {
	for _, section := range []string{
		"ksyscallx", "kprobe.multix", "tc/other", "xdp/other", "netfilterx",
		"fentry.multi/do_sys_open*", "fexit.multi.s/do_sys_open*", "fsession.multi/do_sys_open*",
	} {
		t.Run(section, func(t *testing.T) {
			checkSectionAttach(t, bareSectionAttach{section, "bpf_program__attach", unix.EOPNOTSUPP})
		})
	}
}

// checkSectionAttach attaches a program in tt.section with a descriptor no
// process has open and checks the error against tt.
func checkSectionAttach(t *testing.T, tt bareSectionAttach) {
	t.Helper()

	prog := fakeLoadedProgram()
	prog.sectionName = tt.section
	link, err := BpfProgramAttach(prog)
	if tt.errno != 0 {
		checkAttachError(t, link, err, tt.op, tt.errno)
		return
	}
	if link != nil {
		BpfLinkDestroy(link)
		t.Fatal("attach returned a link")
	}
	var e *Error
	if !errors.As(err, &e) || e.Op != tt.op || e.Errno == unix.EOPNOTSUPP {
		t.Fatalf("attach error = %#v, want op %s and a kernel error", err, tt.op)
	}
}

// TestLoadProgramUnspec checks that a program whose section has no
// definition fails its load with EINVAL and libbpf's message before
// anything reaches the kernel.
func TestLoadProgramUnspec(t *testing.T) {
	obj := openProg(t, "sec_def.bpf.o")
	prog := BpfObjectFindProgramByName(obj, "sec_ksyscallx")
	if prog == nil {
		t.Fatal("program sec_ksyscallx not found")
	}

	err := loadProgram(obj, &progCode{prog: prog, insns: prog.insns}, []byte("GPL\x00"), nil)
	var e *Error
	if !errors.As(err, &e) || e.Op != "bpf_object__load" || e.Errno != unix.EINVAL {
		t.Fatalf("load error = %#v, want bpf_object__load and EINVAL", err)
	}
	if want := "prog 'sec_ksyscallx': missing BPF prog type, check ELF section name 'ksyscallx'"; e.Log != want {
		t.Errorf("log = %q, want %q", e.Log, want)
	}
	if prog.fd != -1 {
		t.Errorf("program descriptor = %d, want -1", prog.fd)
	}
}

// TestCheckTracingMultiTarget checks that a tracing multi section naming a
// module returns ENOTSUP, and that a vmlinux pattern, a bare section and
// any other program pass.
func TestCheckTracingMultiTarget(t *testing.T) {
	tests := []struct {
		section string
		want    error
	}{
		{"fentry.multi/do_sys_open*", nil},
		{"fentry.multi", nil},
		{"fexit.multi.s/vfs_*", nil},
		{"fentry.multi/bpf_testmod:bpf_testmod_*", unix.ENOTSUP},
		{"fsession.multi.s/mod:f", unix.ENOTSUP},
		{"kprobe/mod:f", nil},
	}
	for _, tt := range tests {
		def, _ := findSecDef(tt.section)
		prog := &BpfProgram{name: "p", sectionName: tt.section, expectedAttachType: def.attachType}
		err := checkTracingMultiTarget(prog)
		if tt.want == nil && err != nil || tt.want != nil && !errors.Is(err, tt.want) {
			t.Errorf("%q: error %v, want %v", tt.section, err, tt.want)
		}
	}
}
