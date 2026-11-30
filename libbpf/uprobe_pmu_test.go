// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// fakeLoadedProgram is a program that passes the loaded check. Its
// descriptor is a number no process has open, so the tests fail before they
// could attach it to anything.
func fakeLoadedProgram() *BpfProgram {
	return &BpfProgram{fd: 1 << 30}
}

// setSection puts p in section, with the SEC table entry that matches the
// name without its prefix, or none, as the automatic attach reads it.
func setSection(p *BpfProgram, section string) {
	p.sectionName = progSectionOf(section).name
	p.secDef = nil
	if def, ok := findSecDef(p.sectionName); ok {
		p.secDef = &def
	}
}

// fakeProbePMU points *dir, the sysfs directory of a probe PMU, at a
// temporary directory holding files, a map from path inside the directory to
// its contents, for the rest of the test.
func fakeProbePMU(t *testing.T, dir *string, files map[string]string) {
	t.Helper()

	fake := t.TempDir()
	for name, data := range files {
		path := filepath.Join(fake, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	saved := *dir
	*dir = fake
	t.Cleanup(func() { *dir = saved })
}

// fakeUprobePMU fakes the uprobe PMU directory with files; see fakeProbePMU.
func fakeUprobePMU(t *testing.T, files map[string]string) {
	t.Helper()
	fakeProbePMU(t, &uprobePMUDir, files)
}

// fakeTracefs points the tracefs root at a temporary directory with empty
// probe control files for the rest of the test, and returns the directory.
// A tracefs probe attach appends its commands to kprobe_events or
// uprobe_events there and then fails with ENOENT, because the directory has
// no event IDs.
func fakeTracefs(t *testing.T) string {
	t.Helper()

	root := t.TempDir()
	for _, name := range []string{"kprobe_events", "uprobe_events"} {
		if err := os.WriteFile(filepath.Join(root, name), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	setTracefsDirs(t, root, root)
	return root
}

// setTracefsDirs points the debugfs tracing directory and the tracefs mount
// tracefsRoot chooses from at debugfs and tracefs for the rest of the test.
func setTracefsDirs(t *testing.T, debugfs, tracefs string) {
	t.Helper()

	savedDebugfs, savedTracefs := debugfsTracingDir, tracefsDir
	debugfsTracingDir, tracefsDir = debugfs, tracefs
	t.Cleanup(func() { debugfsTracingDir, tracefsDir = savedDebugfs, savedTracefs })
}

// TestUprobePerfEventAttr checks the attribute of a uprobe PMU event for a
// PMU type and retprobe bit given by the test: the type and size, the
// reference counter offset in the upper half of config, the retprobe bit only
// for a uretprobe, and the probe offset in config2.
func TestUprobePerfEventAttr(t *testing.T) {
	tests := []struct {
		name         string
		perfType     uint32
		retprobe     bool
		retprobeBit  uint32
		offset       uint64
		refCtrOffset uint64
		wantConfig   uint64
	}{
		{"uprobe", 9, false, 0, 0x1024, 0x3000, 0x0000_3000_0000_0000},
		{"uretprobe", 9, true, 0, 0x1024, 0x3000, 0x0000_3000_0000_0001},
		{"bit unused for a uprobe", 7, false, 5, 0x24, 0x2, 0x0000_0002_0000_0000},
		{"other retprobe bit", 7, true, 5, 0x24, 0x2, 0x0000_0002_0000_0020},
		{"largest counter", 9, false, 0, 0x1000, math.MaxUint32, 0xffff_ffff_0000_0000},
		{"no counter", 9, true, 0, 0x10, 0, 0x0000_0000_0000_0001},
		{"plain uprobe", 9, false, 0, 0x1024, 0, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := probePerfEventAttr(tt.perfType, tt.retprobe, tt.retprobeBit, tt.offset, tt.refCtrOffset)
			want := unix.PerfEventAttr{
				Type:   tt.perfType,
				Size:   perfEventAttrSize,
				Config: tt.wantConfig,
				Ext2:   tt.offset,
			}
			if got != want {
				t.Errorf("attr = %+v, want %+v", got, want)
			}
		})
	}
}

// TestPerfEventOpenUprobeRefCtrLimit checks that a reference counter offset
// past 32 bits is EINVAL before the PMU is looked up: the PMU directory is
// empty, so the largest valid offset reaches the lookup and gets ENOENT.
func TestPerfEventOpenUprobeRefCtrLimit(t *testing.T) {
	fakeUprobePMU(t, nil)

	tests := []struct {
		refCtrOffset uint64
		want         syscall.Errno
	}{
		{math.MaxUint32, unix.ENOENT},
		{1 << 32, unix.EINVAL},
		{math.MaxUint64, unix.EINVAL},
	}
	for _, tt := range tests {
		fd, err := perfEventOpenProbe(true, false, "/bin/true", 0x1000, -1, tt.refCtrOffset)
		if fd != -1 || !errors.Is(err, tt.want) {
			t.Errorf("refCtrOffset %#x: %d, %v, want %v", tt.refCtrOffset, fd, err, tt.want)
		}
	}
}

// TestPerfEventOpenUprobeNoPMU covers kernels without the uprobe PMU files:
// no PMU type at all, and a PMU without the retprobe format file, which only
// a uretprobe needs. Both are ENOENT, the error of the missing file, and
// neither reaches the kernel.
func TestPerfEventOpenUprobeNoPMU(t *testing.T) {
	t.Run("no type", func(t *testing.T) {
		fakeUprobePMU(t, nil)
		if _, err := determineUprobePerfType(); !errors.Is(err, unix.ENOENT) {
			t.Errorf("perf type: %v, want ENOENT", err)
		}
		fd, err := perfEventOpenProbe(true, false, "/bin/true", 0x1000, -1, 0x3000)
		if fd != -1 || !errors.Is(err, unix.ENOENT) {
			t.Errorf("open: %d, %v, want ENOENT", fd, err)
		}
	})

	t.Run("no retprobe bit", func(t *testing.T) {
		fakeUprobePMU(t, map[string]string{"type": "9\n"})
		if _, err := determineUprobeRetprobeBit(); !errors.Is(err, unix.ENOENT) {
			t.Errorf("retprobe bit: %v, want ENOENT", err)
		}
		fd, err := perfEventOpenProbe(true, true, "/bin/true", 0x1000, -1, 0x3000)
		if fd != -1 || !errors.Is(err, unix.ENOENT) {
			t.Errorf("open: %d, %v, want ENOENT", fd, err)
		}
	})
}

// TestProbePidCPU checks the perf_event_open pid and cpu of a probe: every
// process on CPU 0, or one process on every CPU.
func TestProbePidCPU(t *testing.T) {
	tests := []struct {
		pid, wantPid, wantCPU int
	}{
		{-1, -1, 0},
		{0, 0, -1},
		{4242, 4242, -1},
		{-2, -1, -1},
	}
	for _, tt := range tests {
		if pid, cpu := probePidCPU(tt.pid); pid != tt.wantPid || cpu != tt.wantCPU {
			t.Errorf("probePidCPU(%d) = %d, %d, want %d, %d", tt.pid, pid, cpu, tt.wantPid, tt.wantCPU)
		}
	}
}

// TestProbePMUFiles reads the PMU type and the retprobe bit of the kprobe and
// uprobe PMUs in the kernel's sysfs formats. Like the C library's scanf, the
// number may follow white space and ends at the first other byte; a file
// without one is EIO.
func TestProbePMUFiles(t *testing.T) {
	const typeFile, bitFile = "type", "format/retprobe"
	pmus := []struct {
		name    string
		dir     *string
		readers map[string]func() (uint32, error)
	}{
		{"kprobe", &kprobePMUDir, map[string]func() (uint32, error){
			typeFile: determineKprobePerfType,
			bitFile:  determineKprobeRetprobeBit,
		}},
		{"uprobe", &uprobePMUDir, map[string]func() (uint32, error){
			typeFile: determineUprobePerfType,
			bitFile:  determineUprobeRetprobeBit,
		}},
	}

	tests := []struct {
		name string
		file string
		data string
		want uint32
		err  syscall.Errno
	}{
		{"type", typeFile, "9\n", 9, 0},
		{"type without newline", typeFile, "7", 7, 0},
		{"type after spaces", typeFile, " 12\n", 12, 0},
		{"type with trailing text", typeFile, "9 uprobe\n", 9, 0},
		{"type not a number", typeFile, "uprobe\n", 0, unix.EIO},
		{"type negative", typeFile, "-1\n", 0, unix.EIO},
		{"type past 31 bits", typeFile, "2147483648\n", 0, unix.EIO},
		{"type empty", typeFile, "", 0, unix.EIO},
		{"bit", bitFile, "config:0\n", 0, 0},
		{"other bit", bitFile, "config:12", 12, 0},
		{"bit range", bitFile, "config:3-4\n", 3, 0},
		{"bit without prefix", bitFile, "0\n", 0, unix.EIO},
		{"bit of another field", bitFile, "config1:0\n", 0, unix.EIO},
		{"bit negative", bitFile, "config:-1\n", 0, unix.EIO},
	}
	for _, pmu := range pmus {
		for _, tt := range tests {
			t.Run(pmu.name+" "+tt.name, func(t *testing.T) {
				fakeProbePMU(t, pmu.dir, map[string]string{tt.file: tt.data})
				got, err := pmu.readers[tt.file]()
				if tt.err != 0 {
					if !errors.Is(err, tt.err) {
						t.Fatalf("read %s %q = %d, %v, want %v", tt.file, tt.data, got, err, tt.err)
					}
					return
				}
				if err != nil || got != tt.want {
					t.Fatalf("read %s %q = %d, %v, want %d", tt.file, tt.data, got, err, tt.want)
				}
			})
		}
	}
}

// uprobeRoute is one attach of TestBpfProgramAttachUprobeRouting: the uprobe
// PMU files the kernel has, the options, the expected error and the tracefs
// group the attach must add and remove an event in, "" for none.
type uprobeRoute struct {
	name   string
	pmu    map[string]string
	opts   BpfUprobeOpts
	want   syscall.Errno
	events string
}

// TestBpfProgramAttachUprobeRouting checks which path a uprobe attach takes
// without a kernel: tracefs is a temporary directory and the uprobe PMU
// directory holds the case's files. A tracefs attach writes its event and
// fails with ENOENT on the missing event ID, which removes the event again; a
// PMU attach stops at the missing retprobe bit or the 32-bit counter limit and
// leaves tracefs alone. Without the PMU type the default mode takes tracefs,
// the perf and link modes are EOPNOTSUPP and a reference counter is EINVAL.
// A BPF cookie is not refused before the attach. The tracefs event is named
// as libbpf names it, after the binary's last path element with its slash.
func TestBpfProgramAttachUprobeRouting(t *testing.T) {
	events := filepath.Join(fakeTracefs(t), uprobeEventsFile)
	const target, label = "/nonexistent/usdt_sema_target", "_usdt_sema_target"
	pmu := map[string]string{"type": "9\n"}

	tests := []uprobeRoute{
		{"default without PMU", nil, BpfUprobeOpts{}, unix.ENOENT, "uprobes"},
		{"uretprobe without PMU", nil, BpfUprobeOpts{Retprobe: true}, unix.ENOENT, "uretprobes"},
		{"cookie without PMU", nil, BpfUprobeOpts{BpfCookie: 1}, unix.ENOENT, "uprobes"},
		{"counter without PMU", nil, BpfUprobeOpts{RefCtrOffset: 0x3000}, unix.EINVAL, ""},
		{"counter past 32 bits without PMU", nil, BpfUprobeOpts{RefCtrOffset: 1 << 32}, unix.EINVAL, ""},
		{"legacy without PMU", nil, BpfUprobeOpts{AttachMode: ProbeAttachModeLegacy}, unix.ENOENT, "uprobes"},
		{"perf without PMU", nil, BpfUprobeOpts{AttachMode: ProbeAttachModePerf}, unix.EOPNOTSUPP, ""},
		{"link without PMU", nil, BpfUprobeOpts{AttachMode: ProbeAttachModeLink}, unix.EOPNOTSUPP, ""},
		{"unknown mode", nil, BpfUprobeOpts{AttachMode: ProbeAttachModeLink + 1}, unix.EINVAL, ""},
		{"negative mode", pmu, BpfUprobeOpts{AttachMode: -1}, unix.EINVAL, ""},
		{"uretprobe without retprobe bit", pmu, BpfUprobeOpts{Retprobe: true}, unix.ENOENT, ""},
		{"perf uretprobe without retprobe bit", pmu, BpfUprobeOpts{Retprobe: true, AttachMode: ProbeAttachModePerf}, unix.ENOENT, ""},
		{"counter past 32 bits", pmu, BpfUprobeOpts{RefCtrOffset: 1 << 32}, unix.EINVAL, ""},
		{"legacy with PMU", pmu, BpfUprobeOpts{AttachMode: ProbeAttachModeLegacy}, unix.ENOENT, "uprobes"},
		{"legacy uretprobe with PMU", pmu, BpfUprobeOpts{Retprobe: true, AttachMode: ProbeAttachModeLegacy}, unix.ENOENT, "uretprobes"},
		{"legacy counter with PMU", pmu, BpfUprobeOpts{RefCtrOffset: 0x3000, AttachMode: ProbeAttachModeLegacy}, unix.EINVAL, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeUprobePMU(t, tt.pmu)
			if err := os.Truncate(events, 0); err != nil {
				t.Fatal(err)
			}

			seq := attachSeq.Load()
			link, err := BpfProgramAttachUprobeOpts(fakeLoadedProgram(), -1, target, 0x1024, &tt.opts)
			if link != nil {
				BpfLinkDestroy(link)
				t.Fatal("attach returned a link")
			}
			if !errors.Is(err, tt.want) {
				t.Fatalf("attach error = %v, want %v", err, tt.want)
			}
			name := fmt.Sprintf("libbpf_%d_%d_%s_0x1024", os.Getpid(), seq, label)
			checkProbeEventCommands(t, string(readTestFile(t, events)), tt.events, name, target+":0x1024")
			checkProbeEventSeq(t, seq, tt.events != "")
		})
	}
}

// checkProbeEventCommands requires the tracefs commands to be the ones libbpf
// writes to add the event name to group for location and remove it again,
// each without a newline, or, when group is "", to be empty.
func checkProbeEventCommands(t *testing.T, commands, group, name, location string) {
	t.Helper()

	want := ""
	if group != "" {
		prefix := "p"
		if group == "kretprobes" || group == "uretprobes" {
			prefix = "r"
		}
		want = fmt.Sprintf("%s:%s/%s %s", prefix, group, name, location) + fmt.Sprintf("-:%s/%s", group, name)
	}
	if commands != want {
		t.Fatalf("probe events got %q, want %q", commands, want)
	}
}

// checkProbeEventSeq requires the event sequence to have moved on by one from
// seq when the attach named a tracefs event, and to be seq otherwise: like
// libbpf, an attach refused before it names an event takes no number.
func checkProbeEventSeq(t *testing.T, seq int32, named bool) {
	t.Helper()

	want := seq
	if named {
		want++
	}
	if got := attachSeq.Load(); got != want {
		t.Errorf("event sequence %d, want %d", got, want)
	}
}

// TestLegacyEventName checks tracefs probe event names against the names
// libbpf's gen_probe_legacy_event_name prints for the same pid, sequence,
// name and offset: the libbpf prefix, the offset in hex, every byte other
// than an ASCII letter or digit turned into '_', including the leading slash
// of a uprobe's path element, and the cut at 63 bytes, which happens before
// the bytes are replaced. The sequence prints as a C int.
func TestLegacyEventName(t *testing.T) {
	tests := []struct {
		pid    int
		seq    int32
		name   string
		offset uint64
		want   string
	}{
		{4242, 0, "do_sys_openat2", 0, "libbpf_4242_0_do_sys_openat2_0x0"},
		{4242, 1, "do_sys_openat2", 0x10, "libbpf_4242_1_do_sys_openat2_0x10"},
		{1, 7, "/exe", 0x1a2b, "libbpf_1_7__exe_0x1a2b"},
		{1, 7, "libc.so.6", 0x9f, "libbpf_1_7_libc_so_6_0x9f"},
		{1, 7, "/libc.so.6", 0x9f, "libbpf_1_7__libc_so_6_0x9f"},
		{1, 7, "tcp_v4_rcv.cold", 0, "libbpf_1_7_tcp_v4_rcv_cold_0x0"},
		{1, 7, "f\xc3\xa9-x", 0, "libbpf_1_7_f___x_0x0"},
		{1, -1, "f", 0, "libbpf_1__1_f_0x0"},
		{1, math.MinInt32, "f", 0, "libbpf_1__2147483648_f_0x0"},
		{4194304, math.MaxInt32, "f", math.MaxUint64, "libbpf_4194304_2147483647_f_0xffffffffffffffff"},
		{1, 0, strings.Repeat("a", 60), 0, "libbpf_1_0_" + strings.Repeat("a", 52)},
		{1, 0, strings.Repeat("a", 52) + ".b", 0, "libbpf_1_0_" + strings.Repeat("a", 52)},
		{1, 0, strings.Repeat("a", 51) + ".b", 0, "libbpf_1_0_" + strings.Repeat("a", 51) + "_"},
		{1, 0, strings.Repeat("a", 46), 0xfff, "libbpf_1_0_" + strings.Repeat("a", 46) + "_0xfff"},
		{1, 0, strings.Repeat("a", 47), 0xfff, "libbpf_1_0_" + strings.Repeat("a", 47) + "_0xff"},
	}
	for _, tt := range tests {
		got := legacyEventName(tt.pid, tt.seq, tt.name, tt.offset)
		if got != tt.want {
			t.Errorf("legacyEventName(%d, %d, %q, %#x) = %q, want %q", tt.pid, tt.seq, tt.name, tt.offset, got, tt.want)
		}
		if len(got) > maxEventNameLen-1 {
			t.Errorf("legacyEventName(%d, %d, %q, %#x) has %d bytes", tt.pid, tt.seq, tt.name, tt.offset, len(got))
		}
	}
}

// TestUprobeEventLabel checks the part of a binary path a tracefs uprobe
// event is named after: from the last slash on, or the whole path without
// one, as libbpf's strrchr(binary_path, '/') ?: binary_path gives it.
func TestUprobeEventLabel(t *testing.T) {
	tests := []struct{ path, want string }{
		{"/proc/self/exe", "/exe"},
		{"/usr/lib/libc.so.6", "/libc.so.6"},
		{"libc.so.6", "libc.so.6"},
		{"lib/", "/"},
		{"/", "/"},
		{"", ""},
	}
	for _, tt := range tests {
		if got := uprobeEventLabel(tt.path); got != tt.want {
			t.Errorf("uprobeEventLabel(%q) = %q, want %q", tt.path, got, tt.want)
		}
	}
}

// TestTracefsRoot checks the tracefs directory choice of libbpf's
// tracefs_path: the debugfs tracing directory whenever it exists, even
// without probe control files, and the tracefs mount when it does not, even
// if the tracefs mount is missing too.
func TestTracefsRoot(t *testing.T) {
	debugfs, tracefs := t.TempDir(), t.TempDir()
	missing := filepath.Join(t.TempDir(), "missing")

	setTracefsDirs(t, debugfs, tracefs)
	if got := tracefsRoot(); got != debugfs {
		t.Errorf("both present: %q, want the debugfs directory %q", got, debugfs)
	}
	setTracefsDirs(t, missing, tracefs)
	if got := tracefsRoot(); got != tracefs {
		t.Errorf("no debugfs directory: %q, want the tracefs mount %q", got, tracefs)
	}
	setTracefsDirs(t, missing, missing+"2")
	if got := tracefsRoot(); got != missing+"2" {
		t.Errorf("neither present: %q, want the tracefs mount %q", got, missing+"2")
	}
}

// TestTracefsRootUnsearchable checks that a debugfs tracing directory the
// effective IDs cannot reach counts as missing, as /sys/kernel/debug, mode
// 0700, makes it for a user without root; root reaches any directory.
func TestTracefsRootUnsearchable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root searches every directory")
	}
	locked := t.TempDir()
	debugfs := filepath.Join(locked, "tracing")
	if err := os.Mkdir(debugfs, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })

	tracefs := t.TempDir()
	setTracefsDirs(t, debugfs, tracefs)
	if got := tracefsRoot(); got != tracefs {
		t.Errorf("unsearchable debugfs: %q, want the tracefs mount %q", got, tracefs)
	}
}

// TestAppendTracefs checks the tracefs writes of libbpf's append_to_file:
// each command is written as given, without a newline, so two commands run
// together in a plain file; a command of 1024 bytes or more is EINVAL and
// never opens the file; and a missing file is the open error.
func TestAppendTracefs(t *testing.T) {
	root := fakeTracefs(t)
	events := filepath.Join(root, kprobeEventsFile)

	add := "p:kprobes/libbpf_1_0_f_0x0 f+0x0"
	if err := appendTracefs(root, kprobeEventsFile, add); err != nil {
		t.Fatalf("append %q: %v", add, err)
	}
	if err := appendTracefs(root, kprobeEventsFile, "-:kprobes/libbpf_1_0_f_0x0"); err != nil {
		t.Fatalf("append remove: %v", err)
	}
	if got, want := string(readTestFile(t, events)), add+"-:kprobes/libbpf_1_0_f_0x0"; got != want {
		t.Errorf("%s = %q, want %q", kprobeEventsFile, got, want)
	}

	if err := os.Truncate(events, 0); err != nil {
		t.Fatal(err)
	}
	longest := strings.Repeat("x", maxTracefsCommandLen-1)
	if err := appendTracefs(root, kprobeEventsFile, longest); err != nil {
		t.Fatalf("append %d bytes: %v", len(longest), err)
	}
	if err := appendTracefs(root, kprobeEventsFile, longest+"x"); !errors.Is(err, unix.EINVAL) {
		t.Errorf("append %d bytes = %v, want EINVAL", len(longest)+1, err)
	}
	if got := string(readTestFile(t, events)); got != longest {
		t.Errorf("%s has %d bytes, want %d", kprobeEventsFile, len(got), len(longest))
	}
	if err := appendTracefs(filepath.Join(root, "missing"), kprobeEventsFile, add); !errors.Is(err, unix.ENOENT) {
		t.Errorf("append to a missing file = %v, want ENOENT", err)
	}
	if err := appendTracefs(filepath.Join(root, "missing"), kprobeEventsFile, longest+"x"); !errors.Is(err, unix.EINVAL) {
		t.Errorf("long append to a missing file = %v, want EINVAL", err)
	}
}
