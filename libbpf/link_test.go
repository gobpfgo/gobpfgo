// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// attachCase is one case of the attach fixture. Mode is the attach mode
// name of a kprobe or uprobe case and "default" for the other kinds; see
// attachModes. An Auto case attaches through BpfProgramAttach and the
// program's section, of which Target is a copy. UniqueMatch is the kprobe
// multi option. A nonzero Errno is the errno libbpf refused the attach with,
// and a nonzero LoadErrno the one its load returned on a kernel that refuses
// the case's program. A tcx or netkit case attaches to the interface Target
// names, or ifindex 0 for an empty Target, and a netfilter case to the
// Netfilter hook; Link is the link libbpf created for such a case, as the
// kernel reported it. A tracing multi case attaches to the pattern Target.
type attachCase struct {
	Kind        string `json:"kind"`
	Object      string `json:"object"`
	Program     string `json:"program"`
	Category    string `json:"category"`
	Target      string `json:"target"`
	Mode        string `json:"mode"`
	Retprobe    bool   `json:"retprobe"`
	Cookie      bool   `json:"cookie"`
	Auto        bool   `json:"auto"`
	UniqueMatch bool   `json:"unique_match"`
	Errno       int    `json:"errno"`
	LoadErrno   int    `json:"load_errno"`
	CookieValue uint64 `json:"cookie_value"`
	Supported   bool   `json:"supported"`
	Triggered   bool   `json:"triggered"`

	Netfilter *attachNetfilterHook `json:"netfilter"`
	Link      *attachLinkInfo      `json:"link"`
}

type attachFixture struct {
	Cases []attachCase `json:"cases"`
}

// attachModes maps the oracle's names of libbpf's probe attach modes to the
// port's.
var attachModes = map[string]ProbeAttachMode{
	"default": ProbeAttachModeDefault,
	"legacy":  ProbeAttachModeLegacy,
	"perf":    ProbeAttachModePerf,
	"link":    ProbeAttachModeLink,
}

// name returns the subtest name of the case. An auto case is named for its
// program. Otherwise it is the kind, followed for a tcx, netkit or netfilter
// case by the program, for a tracing multi case by the target, for a probe
// case by a mode other than the default, by "cookie" when a kind other than
// cookie reads a cookie, by "unique" for UniqueMatch, and by the errno name
// of a refused attach.
func (c attachCase) name() string {
	if c.Auto {
		return "auto_" + c.Program
	}
	name := c.Kind
	if c.net() {
		name += "_" + c.Program
	}
	if c.tracingMulti() {
		name += "_" + c.Target
	}
	if c.probe() && c.Mode != "default" {
		name += "_" + c.Mode
	}
	if c.Cookie && c.Kind != "cookie" {
		name += "_cookie"
	}
	if c.UniqueMatch {
		name += "_unique"
	}
	if c.Errno != 0 {
		name += "_" + strings.ToLower(unix.ErrnoName(syscall.Errno(c.Errno)))
	}
	return name
}

// probe reports whether the case is a kprobe or uprobe, the kinds that take
// an attach mode.
func (c attachCase) probe() bool {
	return c.kprobe() || c.uprobe()
}

func (c attachCase) ksyscall() bool {
	return c.Kind == "ksyscall" || c.Kind == "kretsyscall"
}

func (c attachCase) uprobeMulti() bool {
	return c.Kind == "uprobe_multi" || c.Kind == "uretprobe_multi" || c.Kind == "uprobe_session"
}

// net reports whether the case attaches a tcx, netkit or netfilter link.
func (c attachCase) net() bool {
	return c.Kind == "tcx" || c.Kind == "netkit" || c.Kind == "netfilter"
}

// tracingMulti reports whether the case attaches a tracing multi link.
func (c attachCase) tracingMulti() bool {
	return c.Kind == "fentry_multi" || c.Kind == "fexit_multi" || c.Kind == "fsession_multi"
}

// gated reports whether the case's kernel needs are checked before the
// attach, by attachCaseSkip, so that any attach error fails the case
// instead of being taken for a kernel without the attach type.
func (c attachCase) gated() bool {
	return c.ksyscall() || c.uprobeMulti() || c.Kind == "iter" || c.net() || c.tracingMulti()
}

// attachCaseSkip returns why the running system cannot run a ksyscall,
// uprobe multi, iter, tcx, netkit, netfilter or tracing multi case, or ""
// when it can. A ksyscall cookie needs BPF cookies. The uprobe multi cases
// probe the x86-64 loop target and need the link type, from Linux 6.6 and
// for sessions 6.13. The iter case needs the kernel's bpf_map iterator. A
// net case needs the attach types of its kind and of its object; see
// netCaseSkip. The tracing multi cases name the x86-64 system call handlers
// and need the attach types, from Linux 7.2.
func attachCaseSkip(t *testing.T, c attachCase) string {
	if c.net() {
		return netCaseSkip(t, c)
	}
	switch {
	case c.ksyscall() && c.Cookie && !featBpfCookie.supported():
		return "BPF cookies are not supported by this kernel"
	case c.uprobeMulti() && runtime.GOARCH != "amd64":
		return "the uprobe multi sections probe usdt_loop_target, an x86-64 binary"
	case c.uprobeMulti() && getKernelVersion() < uprobeMultiKernel:
		return fmt.Sprintf("kernel version %#x predates uprobe multi links (%#x)", getKernelVersion(), uprobeMultiKernel)
	case c.Kind == "uprobe_session" && getKernelVersion() < uprobeSessionKernel:
		return fmt.Sprintf("kernel version %#x predates uprobe sessions (%#x)", getKernelVersion(), uprobeSessionKernel)
	case c.Kind == "iter" && !kernelFuncHas(t, "bpf_iter_bpf_map"):
		return "kernel BTF has no bpf_iter_bpf_map"
	case c.tracingMulti() && runtime.GOARCH != "amd64":
		return "the tracing multi cases attach to the x86-64 system call handlers"
	case c.tracingMulti() && !kernelEnumHas(t, "bpf_attach_type", "BPF_TRACE_FENTRY_MULTI"):
		return "kernel lacks BPF_TRACE_FENTRY_MULTI"
	}
	return ""
}

func (c attachCase) kprobe() bool {
	return c.Kind == "kprobe" || c.Kind == "kretprobe"
}

func (c attachCase) uprobe() bool {
	return c.Kind == "uprobe" || c.Kind == "uretprobe"
}

// probeModeSkip returns why the running kernel cannot attach the probe case
// in mode, or "" when it can. The default and legacy modes work on every
// kernel; the perf mode needs the probe's perf PMU, and the link mode also
// BPF perf links. A case that reads a cookie needs BPF cookies.
func probeModeSkip(c attachCase, mode ProbeAttachMode) string {
	determineType := determineKprobePerfType
	if c.uprobe() {
		determineType = determineUprobePerfType
	}
	_, pmuErr := determineType()

	switch {
	case (mode == ProbeAttachModePerf || mode == ProbeAttachModeLink) && pmuErr != nil:
		return fmt.Sprintf("the %s mode needs the %s perf PMU: %v", c.Mode, c.Kind, pmuErr)
	case mode == ProbeAttachModeLink && !perfLinkSupported():
		return "the link mode needs BPF perf links, which this kernel does not support"
	case c.Cookie && !featBpfCookie.supported():
		return "BPF cookies are not supported by this kernel"
	}
	return ""
}

func loadAttachFixture(t *testing.T) attachFixture {
	t.Helper()

	data, err := os.ReadFile("../testdata/oracle/attach.json")
	if err != nil {
		t.Fatalf("read attach fixture: %v", err)
	}
	var f attachFixture
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatalf("parse attach fixture: %v", err)
	}
	if len(f.Cases) == 0 {
		t.Fatal("attach fixture has no cases")
	}
	return f
}

// TestPerfEventAttrSize checks the attribute size the port passes to
// perf_event_open: libbpf's sizeof(struct perf_event_attr), the pinned
// header's PERF_ATTR_SIZE_VER10 of 176 bytes, which sys.PerfEventOpen pads
// the 128-byte Go struct to.
func TestPerfEventAttrSize(t *testing.T) {
	if got := reflect.TypeOf(unix.PerfEventAttr{}).Size(); got != 128 {
		t.Errorf("sizeof(unix.PerfEventAttr) = %d, want 128", got)
	}
	if sys.PerfEventAttrSize != 176 {
		t.Errorf("sys.PerfEventAttrSize = %d, want 176", sys.PerfEventAttrSize)
	}
	if perfEventAttrSize != sys.PerfEventAttrSize {
		t.Errorf("perfEventAttrSize = %d, want sys.PerfEventAttrSize %d", perfEventAttrSize, sys.PerfEventAttrSize)
	}
}

// TestBpfProgramAttachTypes replays the attach fixture: every case libbpf
// attached and fired, the port attaches, fires and detaches the same way, and
// every attach libbpf refused, the port refuses with the same errno. A
// kprobe or uprobe case attaches in the case's mode, with the cookie when it
// reads one; it is skipped only on a kernel without what its mode needs, see
// probeModeSkip, and otherwise must attach. The ksyscall, uprobe multi,
// iter, tcx, netkit and netfilter cases are skipped only for what
// attachCaseSkip finds missing and otherwise must attach; a case that
// records a link must create one of the same type, target and attach type,
// see checkAttachCaseLink. A probe or ksyscall case that reads a cookie
// retypes cookie.bpf.o's tracepoint program as a kprobe program, as the
// oracle does. A fentry, fexit or fmod_ret case skips before the load when
// the kernel BTF has no FUNC of its target. A case without a known mode, as
// in a fixture older than the mode field, fails once the load has shown the
// test can attach. A case whose load libbpf's kernel refused must be
// refused with the same errno here too, or, on a kernel that loads it, is
// skipped: the fixture has no libbpf result to compare, and the dedicated
// root tests, such as TestBpfProgramAttachTracingMultiSections, cover the
// attach there.
func TestBpfProgramAttachTypes(t *testing.T) {
	f := loadAttachFixture(t)

	for _, c := range f.Cases {
		t.Run(c.name(), func(t *testing.T) {
			if c.LoadErrno != 0 {
				checkAttachCaseLoadRefused(t, c)
				return
			}
			if !c.Supported && c.Errno == 0 {
				t.Skip("libbpf reported the attach type as unsupported")
			}
			if reason := attachCaseSkip(t, c); reason != "" {
				t.Skip(reason)
			}
			if c.Kind == "lsm" && !bpfLsmActive() {
				t.Skip("BPF LSM is not active in this kernel")
			}
			if c.Kind == "cookie" && !perfLinkSupported() {
				t.Skip("BPF cookies and perf links are not supported by this kernel")
			}
			if c.Kind == "fentry" || c.Kind == "fexit" || c.Kind == "fmod_ret" {
				skipIfKernelLacksFunc(t, c.Target)
			}
			mode, known := attachModes[c.Mode]
			if known && c.probe() {
				if reason := probeModeSkip(c, mode); reason != "" {
					t.Skip(reason)
				}
			}

			var obj *BpfObject
			var prog *BpfProgram
			if c.Cookie && (c.probe() || c.ksyscall()) {
				obj, prog = loadKprobeRetypedObject(t, "../testdata/progs/"+c.Object, c.Program, BPF_ATTACH_TYPE_UNSPEC)
			} else {
				obj = loadTestObject(t, "../testdata/progs/"+c.Object)
				prog = BpfObjectFindProgramByName(obj, c.Program)
			}
			defer BpfObjectClose(obj)

			if !known || mode != ProbeAttachModeDefault && !c.probe() {
				t.Fatalf("mode %q; regenerate the attach fixture", c.Mode)
			}
			if prog == nil {
				t.Fatalf("program %q not found", c.Program)
			}
			var loopTarget string
			if c.uprobeMulti() {
				loopTarget = loopTargetOnPath(t)
			}
			link, err := attachCaseProgram(t, prog, c, mode)
			if c.Errno != 0 {
				checkAttachErrno(t, link, err, syscall.Errno(c.Errno))
				return
			}
			if err != nil {
				if !c.probe() && !c.gated() && isAttachUnsupported(err) {
					t.Skipf("attach type is not supported by this kernel: %v", err)
				}
				t.Fatalf("attach: %v", err)
			}
			if fd := BpfLinkFD(link); fd < 0 {
				t.Fatalf("link fd = %d", fd)
			}
			if c.Link != nil {
				checkAttachCaseLink(t, c.Link, link, prog)
			}

			triggerAttachCase(t, c, link, loopTarget)

			mapName := "counts"
			if c.Cookie {
				mapName = "cookies"
			}
			got := mapValue(t, obj, mapName)
			if c.Cookie && got != c.CookieValue {
				t.Fatalf("%s value = %d, want cookie %d", mapName, got, c.CookieValue)
			}
			if !c.Cookie && got == 0 {
				t.Fatalf("%s value = 0, want a nonzero count", mapName)
			}

			if err := BpfLinkDetach(link); err != nil {
				t.Fatalf("detach: %v", err)
			}
			if fd := BpfLinkFD(link); fd != -1 {
				t.Fatalf("link fd after detach = %d, want -1", fd)
			}
			if err := BpfLinkDetach(link); err != nil {
				t.Fatalf("second detach: %v", err)
			}
			BpfLinkDestroy(link)
			BpfLinkDestroy(link)
		})
	}
}

func TestBpfProgramAttachPerfEventIoctl(t *testing.T) {
	obj := loadTestObject(t, "../testdata/progs/tracepoint.bpf.o")
	defer BpfObjectClose(obj)
	prog := BpfObjectFindProgramByName(obj, "handle_tracepoint")
	if prog == nil {
		t.Fatal("program handle_tracepoint not found")
	}

	id, err := tracepointID("syscalls", "sys_enter_openat")
	if err != nil {
		t.Fatalf("tracepoint id: %v", err)
	}
	perfFD, err := openTracepointPerf(id, -1, 0)
	if err != nil {
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
			t.Skipf("perf_event_open not permitted: %v", err)
		}
		t.Fatalf("perf_event_open: %v", err)
	}

	link, err := BpfProgramAttachPerfEventOpts(prog, perfFD, &BpfPerfEventOpts{ForceIoctlAttach: true})
	if err != nil {
		unix.Close(perfFD)
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
			t.Skipf("perf event attach not permitted: %v", err)
		}
		t.Fatalf("attach perf event: %v", err)
	}
	defer BpfLinkDestroy(link)

	triggerOpen(t)
	if got := mapValue(t, obj, "counts"); got == 0 {
		t.Fatal("perf event attach did not increment counts")
	}
}

func TestBpfProgramAttachAuto(t *testing.T) {
	for _, path := range []string{"kprobe.bpf.o", "fentry.bpf.o"} {
		t.Run(path, func(t *testing.T) {
			if path == "fentry.bpf.o" {
				skipIfKernelLacksFunc(t, fentryTarget)
			}
			obj := loadTestObject(t, "../testdata/progs/"+path)
			defer BpfObjectClose(obj)

			prog := BpfObjectFindProgramByName(obj, programNameForObject(path))
			if prog == nil {
				t.Fatalf("program not found in %s", path)
			}
			link, err := BpfProgramAttach(prog)
			if err != nil {
				if isAttachUnsupported(err) {
					t.Skipf("auto attach is not supported: %v", err)
				}
				t.Fatalf("auto attach: %v", err)
			}
			defer BpfLinkDestroy(link)

			triggerOpen(t)
			if got := mapValue(t, obj, "counts"); got == 0 {
				t.Fatal("auto attach did not increment counts")
			}
		})
	}
}

func TestBpfLinkPin(t *testing.T) {
	skipIfKernelLacksFunc(t, fentryTarget)
	obj := loadTestObject(t, "../testdata/progs/fentry.bpf.o")
	defer BpfObjectClose(obj)
	prog := BpfObjectFindProgramByName(obj, "handle_fentry")
	if prog == nil {
		t.Fatal("program handle_fentry not found")
	}

	link, err := BpfProgramAttachTrace(prog)
	if err != nil {
		if isAttachUnsupported(err) {
			t.Skipf("fentry attach is not supported: %v", err)
		}
		t.Fatalf("attach trace: %v", err)
	}

	path := fmt.Sprintf("/sys/fs/bpf/gobpfgo-test-%d-link", os.Getpid())
	_ = os.Remove(path)
	if err := BpfLinkPin(link, path); err != nil {
		BpfLinkDestroy(link)
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.EINVAL) {
			t.Skipf("link pinning is not available: %v", err)
		}
		t.Fatalf("pin: %v", err)
	}
	if got := BpfLinkPinPath(link); got != path {
		t.Fatalf("pin path = %q, want %q", got, path)
	}
	if err := BpfLinkPin(link, path); !errors.Is(err, unix.EBUSY) {
		t.Fatalf("second pin = %v, want EBUSY", err)
	}

	triggerOpen(t)
	if got := mapValue(t, obj, "counts"); got == 0 {
		t.Fatal("pinned link did not increment counts")
	}

	// Destroy only closes the descriptor; the pinned link stays attached.
	BpfLinkDestroy(link)
	opened, err := BpfLinkOpen(path)
	if err != nil {
		t.Fatalf("open pinned link: %v", err)
	}
	if fd := BpfLinkFD(opened); fd < 0 {
		t.Fatalf("opened link fd = %d", fd)
	}
	if got := BpfLinkPinPath(opened); got != path {
		t.Fatalf("opened pin path = %q, want %q", got, path)
	}

	triggerOpen(t)
	if got := mapValue(t, obj, "counts"); got < 2 {
		t.Fatalf("reopened link count = %d, want at least 2", got)
	}

	if err := BpfLinkUnpin(opened); err != nil {
		t.Fatalf("unpin: %v", err)
	}
	BpfLinkDestroy(opened)
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("pin path still exists: %v", err)
	}
	if err := BpfLinkUnpin(opened); !errors.Is(err, unix.EINVAL) {
		t.Fatalf("unpin without a path = %v, want EINVAL", err)
	}
}

// TestBpfLinkUpdateProgram tries to update a tracepoint link to another
// program. The kernel updates only some link types, XDP among them, which
// TestBpfLinkUpdateProgramXDP covers; it refuses a tracepoint's perf link,
// and the test then skips.
func TestBpfLinkUpdateProgram(t *testing.T) {
	first := loadTestObject(t, "../testdata/progs/tracepoint.bpf.o")
	defer BpfObjectClose(first)
	second := loadTestObject(t, "../testdata/progs/tracepoint_alt.bpf.o")
	defer BpfObjectClose(second)

	prog := BpfObjectFindProgramByName(first, "handle_tracepoint")
	alt := BpfObjectFindProgramByName(second, "handle_alt")
	if prog == nil || alt == nil {
		t.Fatal("tracepoint programs not found")
	}

	link, err := BpfProgramAttachTracepoint(prog, "syscalls", "sys_enter_openat")
	if err != nil {
		if isAttachUnsupported(err) {
			t.Skipf("tracepoint attach is not supported: %v", err)
		}
		t.Fatalf("attach tracepoint: %v", err)
	}
	defer BpfLinkDestroy(link)

	triggerOpen(t)
	if got := mapValue(t, first, "counts"); got == 0 {
		t.Fatal("first program did not run")
	}

	if err := BpfLinkUpdateProgram(link, alt); err != nil {
		if isAttachUnsupported(err) {
			t.Skipf("the kernel does not update a tracepoint link: %v", err)
		}
		t.Fatalf("update program: %v", err)
	}

	triggerOpen(t)
	if got := mapValue(t, second, "alt"); got != 0x99 {
		t.Fatalf("updated program value = %#x, want 0x99", got)
	}
}

func TestBpfLinkUpdateUnloadedProgram(t *testing.T) {
	link := &BpfLink{fd: -1, perfFD: -1}
	if err := BpfLinkUpdateProgram(link, nil); !errors.Is(err, unix.EINVAL) {
		t.Fatalf("update unloaded = %v, want EINVAL", err)
	}
}

// uprobeTarget is the function the uprobe cases attach to. The noinline
// directive keeps a symbol the ELF lookup can find.
//
//go:noinline
func uprobeTarget() {
	uprobeTargetCalls++
}

var uprobeTargetCalls int

// uprobeTargetOffset returns the file offset of uprobeTarget in the running
// test binary. The go test runner strips the binary, so the offset comes from
// the runtime entry address and the executable section headers instead of the
// symbol table.
func uprobeTargetOffset(t *testing.T) uint64 {
	t.Helper()

	f, err := elf.Open("/proc/self/exe")
	if err != nil {
		t.Fatalf("open self: %v", err)
	}
	defer f.Close()

	entry := uint64(runtime.FuncForPC(reflect.ValueOf(uprobeTarget).Pointer()).Entry())
	base := uint64(0)
	if f.Type == elf.ET_DYN {
		base = executableBase(t)
	}
	for _, section := range f.Sections {
		if section.Type != elf.SHT_PROGBITS || section.Flags&elf.SHF_EXECINSTR == 0 {
			continue
		}
		start := base + section.Addr
		if entry >= start && entry < start+section.Size {
			return entry - base - section.Addr + section.Offset
		}
	}

	t.Fatalf("function entry %#x is not in an executable section", entry)
	return 0
}

// executableBase returns the load address of the first executable mapping of
// the running binary. It is only needed for position-independent binaries.
func executableBase(t *testing.T) uint64 {
	t.Helper()

	exe, err := os.Readlink("/proc/self/exe")
	if err != nil {
		t.Fatalf("readlink self: %v", err)
	}
	maps, err := os.ReadFile("/proc/self/maps")
	if err != nil {
		t.Fatalf("read maps: %v", err)
	}
	for _, line := range strings.Split(string(maps), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 || fields[5] != exe || fields[2] != "00000000" {
			continue
		}
		start := strings.SplitN(fields[0], "-", 2)[0]
		addr, err := strconv.ParseUint(start, 16, 64)
		if err != nil {
			t.Fatalf("parse map start %q: %v", start, err)
		}
		return addr
	}

	t.Fatalf("no mapping for %s", exe)
	return 0
}

// attachCaseProgram attaches prog as case c, a kprobe or uprobe in mode and
// with the case's cookie, if it reads one.
func attachCaseProgram(t *testing.T, prog *BpfProgram, c attachCase, mode ProbeAttachMode) (*BpfLink, error) {
	t.Helper()

	var cookie uint64
	if c.Cookie {
		cookie = c.CookieValue
	}
	if c.Auto {
		return BpfProgramAttach(prog)
	}
	switch c.Kind {
	case "kprobe", "kretprobe":
		return BpfProgramAttachKprobeOpts(prog, c.Target, &BpfKprobeOpts{
			BpfCookie:  cookie,
			Retprobe:   c.Retprobe,
			AttachMode: mode,
		})
	case "tracepoint":
		return BpfProgramAttachTracepoint(prog, c.Category, c.Target)
	case "uprobe", "uretprobe":
		return BpfProgramAttachUprobeOpts(prog, 0, "/proc/self/exe", uprobeTargetOffset(t), &BpfUprobeOpts{
			BpfCookie:  cookie,
			Retprobe:   c.Retprobe,
			AttachMode: mode,
		})
	case "fentry", "fexit":
		return BpfProgramAttachTrace(prog)
	case "lsm":
		return BpfProgramAttachLsm(prog)
	case "raw_tracepoint":
		return BpfProgramAttachRawTracepoint(prog, c.Target)
	case "kprobe_multi", "kretprobe_multi":
		return BpfProgramAttachKprobeMulti(prog, &BpfKprobeMultiOpts{
			Pattern:     c.Target,
			Retprobe:    c.Retprobe,
			UniqueMatch: c.UniqueMatch,
		})
	case "ksyscall", "kretsyscall":
		return BpfProgramAttachKsyscall(prog, c.Target, &BpfKsyscallOpts{
			BpfCookie: cookie,
			Retprobe:  c.Retprobe,
		})
	case "iter":
		return BpfProgramAttachIter(prog, nil)
	case "cookie":
		return BpfProgramAttachTracepointOpts(prog, c.Category, c.Target, &BpfTracepointOpts{
			BpfCookie: c.CookieValue,
		})
	case "tcx", "netkit", "netfilter":
		return attachNetCase(t, prog, c)
	case "fentry_multi", "fexit_multi", "fsession_multi":
		return BpfProgramAttachTracingMulti(prog, c.Target, nil)
	default:
		return nil, fmt.Errorf("unknown attach case %q", c.Kind)
	}
}

// triggerAttachCase makes the event of case c happen once: a call of
// uprobeTarget, a getpid system call, a round of the loop target at
// loopTarget, a read of the iterator link through BpfIterCreate, a UDP
// datagram to the loopback address, getresuid and getresgid calls, or an
// open.
func triggerAttachCase(t *testing.T, c attachCase, link *BpfLink, loopTarget string) {
	t.Helper()

	switch {
	case c.uprobe():
		uprobeTarget()
	case c.ksyscall():
		unix.Getpid()
	case c.uprobeMulti():
		target := startUsdtTarget(t, loopTarget)
		target.trigger(t)
		target.stop(t)
	case c.Kind == "iter":
		if data := readIter(t, BpfLinkFD(link)); len(data) == 0 {
			t.Fatal("the iterator read no records")
		}
	case c.net():
		sendLoopbackDatagram(t)
	case c.tracingMulti():
		triggerTracingMulti()
	default:
		triggerOpen(t)
	}
}

// checkAttachCaseLoadRefused loads the object of case c, whose load libbpf's
// kernel refused with c.LoadErrno. A load that fails must fail with that
// errno; a kernel that loads the object skips the case, since the fixture
// has no libbpf attach result to compare. bpf() refused to the caller skips
// too.
func checkAttachCaseLoadRefused(t *testing.T, c attachCase) {
	t.Helper()

	path := "../testdata/progs/" + c.Object
	obj, err := BpfObjectOpenFile(path, nil)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer BpfObjectClose(obj)

	want := syscall.Errno(c.LoadErrno)
	err = BpfObjectLoad(obj)
	skipIfNotPermitted(t, err)
	if err == nil {
		t.Skipf("libbpf's kernel refused the load with %v; this kernel loads %s, so there is no libbpf result to compare", want, c.Object)
	}
	if !errors.Is(err, want) {
		t.Fatalf("load %s = %v, want libbpf's %v", c.Object, err, want)
	}
}

// loopTargetOnPath copies the loop target into the test's temporary
// directory, makes that directory the only PATH entry, where the uprobe
// multi sections' bare usdt_loop_target name is searched, and returns the
// copy's path. Without a PID filter a uprobe traps every process that maps
// its file, so the test probes its own copy.
func loopTargetOnPath(t *testing.T) string {
	t.Helper()

	path := privateUsdtTarget(t, usdtTargetPath)
	t.Setenv("PATH", filepath.Dir(path))
	return path
}

// checkAttachErrno requires an attach to have failed with errno and no link.
func checkAttachErrno(t *testing.T, link *BpfLink, err error, errno syscall.Errno) {
	t.Helper()

	if link != nil {
		BpfLinkDestroy(link)
		t.Fatalf("attach returned a link, want %v", errno)
	}
	if !errors.Is(err, errno) {
		t.Fatalf("attach error = %v, want %v", err, errno)
	}
}

func triggerOpen(t *testing.T) {
	t.Helper()

	file, err := os.Open("/dev/null")
	if err != nil {
		t.Fatalf("open /dev/null: %v", err)
	}
	_ = file.Close()
}

func loadTestObject(t *testing.T, path string) *BpfObject {
	t.Helper()
	return loadTestObjectOpts(t, path, nil)
}

// loadTestObjectOpts opens path with opts and loads it, skipping the test when
// the kernel refuses bpf() with EPERM or EACCES. opts may be nil.
func loadTestObjectOpts(t *testing.T, path string, opts *BpfObjectOpenOpts) *BpfObject {
	t.Helper()

	obj, err := BpfObjectOpenFile(path, opts)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	if err := BpfObjectLoad(obj); err != nil {
		BpfObjectClose(obj)
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
			t.Skipf("bpf() not permitted: %v", err)
		}
		t.Fatalf("load %s: %v", path, err)
	}
	return obj
}

// bpfLsmActive reports whether the kernel has the BPF LSM enabled. Without
// it an LSM program attaches but its hook never runs.
func bpfLsmActive() bool {
	data, err := os.ReadFile("/sys/kernel/security/lsm")
	if err != nil {
		return false
	}
	for _, name := range strings.Split(strings.TrimSpace(string(data)), ",") {
		if name == "bpf" {
			return true
		}
	}
	return false
}

// isAttachUnsupported reports whether err is an errno the kernel returns
// for an attach it does not support. ENOTSUPP (524) is the errno of a kernel
// without a BPF trampoline, such as arm64 before 6.0, for fentry and fexit.
func isAttachUnsupported(err error) bool {
	return errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EINVAL) ||
		errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTSUP) ||
		errors.Is(err, enotsupp)
}

// fentryTarget is the kernel function the programs of fentry.bpf.o attach
// to.
const fentryTarget = "do_sys_openat2"

// skipIfKernelLacksFunc skips the test when the running kernel's BTF has no
// FUNC name. A fentry, fexit or fmod_ret program against such a function
// fails to load with ENOENT; the arm64 5.10 BTF, for one, has no
// do_sys_openat2. It fails the test when the kernel BTF cannot be read, like
// kernelFuncHas.
func skipIfKernelLacksFunc(t *testing.T, name string) {
	t.Helper()

	if !kernelFuncHas(t, name) {
		t.Skipf("kernel BTF has no FUNC %s", name)
	}
}

func programNameForObject(path string) string {
	switch path {
	case "kprobe.bpf.o":
		return "handle_open"
	case "fentry.bpf.o":
		return "handle_fentry"
	default:
		return ""
	}
}

func mapValue(t *testing.T, obj *BpfObject, name string) uint64 {
	t.Helper()

	m := BpfObjectFindMapByName(obj, name)
	if m == nil {
		t.Fatalf("map %q not found", name)
	}
	if BpfMapValueSize(m) < 8 {
		t.Fatalf("map %q value size = %d, want at least 8", name, BpfMapValueSize(m))
	}

	key := make([]byte, BpfMapKeySize(m))
	value := make([]byte, BpfMapValueSize(m))
	if err := BpfMapLookupElem(m, key, value, 0); err != nil {
		t.Fatalf("lookup %s: %v", name, err)
	}
	return binary.NativeEndian.Uint64(value)
}
