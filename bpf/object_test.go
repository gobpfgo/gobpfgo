// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package bpf_test

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/fstest"

	"github.com/gobpfgo/gobpfgo/bpf"
	"github.com/gobpfgo/gobpfgo/libbpf"
	"golang.org/x/sys/unix"
)

const (
	progsDir         = "../testdata/progs"
	oracleDir        = "../testdata/oracle"
	kprobeObject     = progsDir + "/kprobe.bpf.o"
	globalDataObject = progsDir + "/global_data.bpf.o"

	// dataMagic is the initial value of global_data.bpf.c's data_magic, the
	// first .data variable.
	dataMagic = 0xfeedfacecafebeef
)

// openFixture is the part of an open oracle fixture the layer exposes: the
// object name and libbpf's maps and programs, in libbpf's order.
type openFixture struct {
	ObjectName string        `json:"object_name"`
	Maps       []mapMeta     `json:"maps"`
	Programs   []programMeta `json:"programs"`
}

type mapMeta struct {
	Name           string `json:"name"`
	Type           uint32 `json:"type"`
	KeySize        uint32 `json:"key_size"`
	ValueSize      uint32 `json:"value_size"`
	MaxEntries     uint32 `json:"max_entries"`
	MapFlags       uint32 `json:"map_flags"`
	BtfKeyTypeID   uint32 `json:"btf_key_type_id"`
	BtfValueTypeID uint32 `json:"btf_value_type_id"`
}

type programMeta struct {
	Name               string `json:"name"`
	Type               uint32 `json:"type"`
	ExpectedAttachType uint32 `json:"expected_attach_type"`
	Section            string `json:"section"`
	InsnCnt            int    `json:"insn_cnt"`
}

func loadOpenFixture(t *testing.T, name string) openFixture {
	t.Helper()

	data, err := os.ReadFile(filepath.Join(oracleDir, name))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	var f openFixture
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatalf("parse fixture %s: %v", name, err)
	}
	return f
}

// openObject opens path through the layer and closes it when the test ends.
func openObject(t *testing.T, path string) *bpf.Object {
	t.Helper()

	obj, err := bpf.OpenFile(path, nil)
	if err != nil {
		t.Fatalf("OpenFile %s: %v", path, err)
	}
	t.Cleanup(func() { obj.Close() })
	return obj
}

func mapMetaOf(m *bpf.Map) mapMeta {
	return mapMeta{
		Name:           m.Name(),
		Type:           uint32(m.Type()),
		KeySize:        m.KeySize(),
		ValueSize:      m.ValueSize(),
		MaxEntries:     m.MaxEntries(),
		MapFlags:       m.Flags(),
		BtfKeyTypeID:   m.BtfKeyTypeID(),
		BtfValueTypeID: m.BtfValueTypeID(),
	}
}

func programMetaOf(p *bpf.Program) programMeta {
	return programMeta{
		Name:               p.Name(),
		Type:               uint32(p.Type()),
		ExpectedAttachType: uint32(p.ExpectedAttachType()),
		Section:            p.SectionName(),
		InsnCnt:            p.InsnCnt(),
	}
}

// TestObjectMatchesOpenFixture opens each object through the layer and
// compares the name, the map and program order and their metadata with the
// libbpf open oracle. It also checks that Programs and Maps return the same
// wrappers on every call and that Program and Map find them by name.
func TestObjectMatchesOpenFixture(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ object, fixture string }{
		{"kprobe.bpf.o", "open.json"},
		{"global_data.bpf.o", "open-global-data.json"},
		{"kconfig.bpf.o", "open-kconfig.json"},
		{"percpu.bpf.o", "open-percpu.json"},
		{"subprog_arg_ctx.bpf.o", "open-subprog-arg-ctx.json"},
	} {
		t.Run(tc.object, func(t *testing.T) {
			t.Parallel()

			f := loadOpenFixture(t, tc.fixture)
			obj := openObject(t, filepath.Join(progsDir, tc.object))

			if got := obj.Name(); got != f.ObjectName {
				t.Errorf("Name = %q, want %q", got, f.ObjectName)
			}
			checkMaps(t, obj, f.Maps)
			checkPrograms(t, obj, f.Programs)
		})
	}
}

func checkMaps(t *testing.T, obj *bpf.Object, want []mapMeta) {
	t.Helper()

	maps := obj.Maps()
	var got []mapMeta
	for _, m := range maps {
		got = append(got, mapMetaOf(m))
		if found := obj.Map(m.Name()); found != m {
			t.Errorf("Map(%q) = %p, want %p", m.Name(), found, m)
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("maps = %+v, want %+v", got, want)
	}
	if again := obj.Maps(); !slices.Equal(again, maps) {
		t.Error("a second Maps call returned different wrappers")
	}
}

func checkPrograms(t *testing.T, obj *bpf.Object, want []programMeta) {
	t.Helper()

	progs := obj.Programs()
	var got []programMeta
	for _, p := range progs {
		got = append(got, programMetaOf(p))
		if found := obj.Program(p.Name()); found != p {
			t.Errorf("Program(%q) = %p, want %p", p.Name(), found, p)
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("programs = %+v, want %+v", got, want)
	}
	if again := obj.Programs(); !slices.Equal(again, progs) {
		t.Error("a second Programs call returned different wrappers")
	}
}

// TestKprobeObjectOpen checks the kprobe object before Load: the lookups by
// name, the unloaded descriptors and instructions, and the map element
// operations, which the core rejects with its own ENOENT.
func TestKprobeObjectOpen(t *testing.T) {
	t.Parallel()

	obj := openObject(t, kprobeObject)
	prog := obj.Program("handle_open")
	counts := obj.Map("counts")
	if prog == nil || counts == nil {
		t.Fatalf("Program(handle_open) = %v, Map(counts) = %v", prog, counts)
	}
	if obj.Program("missing") != nil || obj.Map("missing") != nil {
		t.Error("a missing name returned a wrapper")
	}

	if prog.FD() != -1 || counts.FD() != -1 {
		t.Errorf("FDs before Load = %d, %d, want -1", prog.FD(), counts.FD())
	}
	if got, want := len(prog.Insns()), 8*prog.InsnCnt(); got != want || got == 0 {
		t.Errorf("Insns length = %d, want %d and nonzero", got, want)
	}
	if counts.IsPinned() {
		t.Error("counts is pinned before Load")
	}
	if obj.BTF() == nil {
		t.Error("BTF = nil for an object with BTF")
	}
	if fd := obj.TokenFD(); fd != -1 {
		t.Errorf("TokenFD before Load = %d, want -1", fd)
	}

	key := make([]byte, counts.KeySize())
	value := make([]byte, counts.ValueSize())
	for name, err := range map[string]error{
		"Lookup":          counts.Lookup(key, value, 0),
		"Update":          counts.Update(key, value, 0),
		"Delete":          counts.Delete(key, 0),
		"LookupAndDelete": counts.LookupAndDelete(key, value, 0),
		"NextKey":         counts.NextKey(nil, key),
	} {
		var coreErr *libbpf.Error
		if !errors.As(err, &coreErr) || coreErr.Errno != syscall.ENOENT {
			t.Errorf("%s before Load = %v, want the core ENOENT error", name, err)
		}
	}
}

// TestMapInitialValueOpen checks the initial value of global_data.bpf.o's
// .data map through the layer before Load: it is the core's buffer, a copy
// set with SetInitialValue shows in it, and the core rejects a value of
// another size and a .maps definition with EINVAL. After Close it is nil and
// SetInitialValue returns ErrClosed.
func TestMapInitialValueOpen(t *testing.T) {
	t.Parallel()

	obj, err := bpf.OpenFile(globalDataObject, nil)
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	data := obj.Map(".data")
	if data == nil {
		t.Fatal("no .data map")
	}
	initial := data.InitialValue()
	if len(initial) != int(data.ValueSize()) || binary.NativeEndian.Uint64(initial) != dataMagic {
		t.Fatalf(".data initial value = %x, want %d bytes starting with data_magic", initial, data.ValueSize())
	}

	value := bytes.Repeat([]byte{0x5a}, len(initial))
	if err := data.SetInitialValue(value); err != nil {
		t.Fatalf("SetInitialValue: %v", err)
	}
	if !bytes.Equal(data.InitialValue(), value) {
		t.Errorf(".data initial value = %x after the set, want %x", data.InitialValue(), value)
	}
	checkCoreErrno(t, "SetInitialValue with a short value", data.SetInitialValue(value[1:]), syscall.EINVAL)

	obj.Close()
	if data.InitialValue() != nil {
		t.Error("InitialValue after Close is not nil")
	}
	if err := data.SetInitialValue(value); !errors.Is(err, bpf.ErrClosed) {
		t.Errorf("SetInitialValue after Close = %v, want ErrClosed", err)
	}
}

// checkCoreErrno fails the test unless err is the core *libbpf.Error with
// errno.
func checkCoreErrno(t *testing.T, what string, err error, errno syscall.Errno) {
	t.Helper()

	var coreErr *libbpf.Error
	if !errors.As(err, &coreErr) || coreErr.Errno != errno {
		t.Errorf("%s = %v, want the core %v error", what, err, errno)
	}
}

// TestMapInternalAndPinPath checks IsInternal on a .maps definition and an
// internal map, and that PinPath follows SetPinPath without touching bpffs.
func TestMapInternalAndPinPath(t *testing.T) {
	t.Parallel()

	obj := openObject(t, filepath.Join(progsDir, "kconfig.bpf.o"))
	values, kconfig := obj.Map("values"), obj.Map(".kconfig")
	if values == nil || kconfig == nil {
		t.Fatalf("Map(values) = %v, Map(.kconfig) = %v", values, kconfig)
	}
	if values.IsInternal() || !kconfig.IsInternal() {
		t.Errorf("IsInternal: values %v, .kconfig %v, want false, true", values.IsInternal(), kconfig.IsInternal())
	}

	if got := values.PinPath(); got != "" {
		t.Errorf("PinPath at open = %q, want empty", got)
	}
	path := "/sys/fs/bpf/gobpfgo_values"
	if err := values.SetPinPath(&path); err != nil {
		t.Fatalf("SetPinPath: %v", err)
	}
	if got := values.PinPath(); got != path {
		t.Errorf("PinPath = %q, want %q", got, path)
	}
	if err := values.SetPinPath(nil); err != nil {
		t.Fatalf("SetPinPath(nil): %v", err)
	}
	if got := values.PinPath(); got != "" {
		t.Errorf("PinPath after clear = %q, want empty", got)
	}
}

// TestOpenLinkError checks that an OpenLink failure is the core error.
func TestOpenLinkError(t *testing.T) {
	t.Parallel()

	link, err := bpf.OpenLink("")
	var coreErr *libbpf.Error
	if link != nil || !errors.As(err, &coreErr) || coreErr.Errno != syscall.EINVAL {
		t.Fatalf("OpenLink(\"\") = %v, %v, want nil and the core EINVAL error", link, err)
	}
}

// TestOpenMem opens the kprobe object from memory, with the default and an
// explicit object name.
func TestOpenMem(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile(kprobeObject)
	if err != nil {
		t.Fatalf("read %s: %v", kprobeObject, err)
	}
	name := "kprobe_mem"
	opts := libbpf.NewBpfObjectOpenOpts()
	opts.ObjectName = &name

	for _, tc := range []struct {
		opts *libbpf.BpfObjectOpenOpts
		want string
	}{
		{nil, "mem"},
		{opts, name},
	} {
		obj, err := bpf.OpenMem(data, tc.opts)
		if err != nil {
			t.Fatalf("OpenMem: %v", err)
		}
		if got := obj.Name(); got != tc.want {
			t.Errorf("Name = %q, want %q", got, tc.want)
		}
		if obj.Program("handle_open") == nil || obj.Map("counts") == nil {
			t.Error("OpenMem object is missing handle_open or counts")
		}
		obj.Close()
	}
}

// TestOpenFS opens the kprobe object from an fs.FS, with the name derived
// from the path, an explicit name, a missing entry, and the caller's
// options left untouched.
func TestOpenFS(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile(kprobeObject)
	if err != nil {
		t.Fatalf("read %s: %v", kprobeObject, err)
	}
	fsys := fstest.MapFS{
		"objs/kprobe.bpf.o": {Data: data},
		"objs/named.bpf.o":  {Data: data},
	}

	name := "explicit"
	opts := libbpf.NewBpfObjectOpenOpts()
	opts.ObjectName = &name

	for _, tc := range []struct {
		path string
		opts *libbpf.BpfObjectOpenOpts
		want string
	}{
		{"objs/kprobe.bpf.o", nil, "kprobe"},
		{"objs/named.bpf.o", opts, name},
	} {
		obj, err := bpf.OpenFS(fsys, tc.path, tc.opts)
		if err != nil {
			t.Fatalf("OpenFS(%q): %v", tc.path, err)
		}
		if got := obj.Name(); got != tc.want {
			t.Errorf("OpenFS(%q) Name = %q, want %q", tc.path, got, tc.want)
		}
		if obj.Program("handle_open") == nil || obj.Map("counts") == nil {
			t.Errorf("OpenFS(%q) is missing handle_open or counts", tc.path)
		}
		obj.Close()
	}

	// The options are copied: the derived name never reaches the caller.
	plain := libbpf.NewBpfObjectOpenOpts()
	obj, err := bpf.OpenFS(fsys, "objs/kprobe.bpf.o", plain)
	if err != nil {
		t.Fatalf("OpenFS with plain options: %v", err)
	}
	if plain.ObjectName != nil {
		t.Error("OpenFS wrote the derived object name into the caller's options")
	}
	obj.Close()

	if _, err := bpf.OpenFS(fsys, "objs/missing.bpf.o", nil); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("OpenFS of a missing name = %v, want fs.ErrNotExist", err)
	}
}

// TestOpenFileError checks that an open failure is the core error.
func TestOpenFileError(t *testing.T) {
	t.Parallel()

	obj, err := bpf.OpenFile(filepath.Join(progsDir, "missing.bpf.o"), nil)
	var coreErr *libbpf.Error
	if obj != nil || !errors.As(err, &coreErr) || !errors.Is(err, syscall.ENOENT) {
		t.Fatalf("OpenFile missing = %v, %v, want nil and the core ENOENT error", obj, err)
	}
}

// TestObjectClose checks that Close is idempotent and that afterwards every
// method with an error result returns ErrClosed and the accessors return
// zero values.
func TestObjectClose(t *testing.T) {
	t.Parallel()

	obj, err := bpf.OpenFile(kprobeObject, nil)
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	prog := obj.Program("handle_open")
	counts := obj.Map("counts")
	pinPath := "/sys/fs/bpf/gobpfgo_counts"
	if err := counts.SetPinPath(&pinPath); err != nil {
		t.Fatalf("SetPinPath: %v", err)
	}

	for range 2 {
		if err := obj.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
	}

	for _, c := range errorMethods(obj, prog, counts) {
		if err := c.call(); !errors.Is(err, bpf.ErrClosed) {
			t.Errorf("%s after Close = %v, want ErrClosed", c.name, err)
		}
	}
	checkClosedAccessors(t, obj, prog, counts)
}

type methodCall struct {
	name string
	call func() error
}

// errorMethods returns a call of every Object, Program and Map method that
// has an error result, plus Link.UpdateProgram with prog and Link.UpdateMap
// with counts. An attach method that returns a Link reports an error for
// it, and so do Clone for a descriptor other than -1 and InnerMap for a
// Map.
func errorMethods(obj *bpf.Object, prog *bpf.Program, counts *bpf.Map) []methodCall {
	path := "/sys/fs/bpf/gobpfgo_closed"
	buf := make([]byte, 8)
	attach := func(l *bpf.Link, err error) error {
		if l != nil {
			l.Destroy()
			return errors.New("returned a Link")
		}
		return err
	}
	return []methodCall{
		{"Object.Load", obj.Load},
		{"Object.Prepare", obj.Prepare},
		{"Object.Pin", func() error { return obj.Pin(path) }},
		{"Object.Unpin", func() error { return obj.Unpin(path) }},
		{"Object.PinMaps", func() error { return obj.PinMaps(&path) }},
		{"Object.UnpinMaps", func() error { return obj.UnpinMaps(nil) }},
		{"Object.PinPrograms", func() error { return obj.PinPrograms(path) }},
		{"Object.UnpinPrograms", func() error { return obj.UnpinPrograms(path) }},
		{"Program.Load", prog.Load},
		{"Program.Clone", func() error {
			fd, err := prog.Clone(nil)
			if fd != -1 {
				return errors.New("returned a descriptor")
			}
			return err
		}},
		{"Program.SetType", func() error { return prog.SetType(libbpf.BPF_PROG_TYPE_XDP) }},
		{"Program.SetExpectedAttachType", func() error { return prog.SetExpectedAttachType(libbpf.BPF_XDP) }},
		{"Program.SetFlags", func() error { return prog.SetFlags(0) }},
		{"Program.AddFlags", func() error { return prog.AddFlags(libbpf.BPF_F_SLEEPABLE) }},
		{"Program.ClearFlags", func() error { return prog.ClearFlags(libbpf.BPF_F_SLEEPABLE) }},
		{"Program.SetInsns", func() error { return prog.SetInsns(buf) }},
		{"Program.SetLogLevel", func() error { return prog.SetLogLevel(1) }},
		{"Program.SetLogBuf", func() error { return prog.SetLogBuf(buf, uintptr(len(buf))) }},
		{"Program.SetAutoload", func() error { return prog.SetAutoload(true) }},
		{"Program.SetLoadStrategy", func() error { return prog.SetLoadStrategy(libbpf.BPF_PROG_LOAD_STRATEGY_AUTO) }},
		{"Program.Pin", func() error { return prog.Pin(path) }},
		{"Program.Unpin", func() error { return prog.Unpin(path) }},
		{"Program.Info", func() error { _, err := prog.Info(); return err }},
		{"Program.BindMap", func() error { return prog.BindMap(counts) }},
		{"Program.SetAttachTarget", func() error { return prog.SetAttachTarget(3, "xdp_pass") }},
		{"Program.AttachKprobe", func() error { return attach(prog.AttachKprobe(false, "do_sys_openat2")) }},
		{"Program.AttachKprobeOpts", func() error { return attach(prog.AttachKprobeOpts("do_sys_openat2", nil)) }},
		{"Program.AttachKsyscall", func() error { return attach(prog.AttachKsyscall("getpid", nil)) }},
		{"Program.AttachUprobe", func() error { return attach(prog.AttachUprobe(-1, "/bin/true", 0)) }},
		{"Program.AttachUprobeOpts", func() error { return attach(prog.AttachUprobeOpts(-1, "/bin/true", 0, nil)) }},
		{"Program.AttachTracepoint", func() error { return attach(prog.AttachTracepoint("syscalls", "sys_enter_openat")) }},
		{"Program.AttachTracepointOpts", func() error {
			return attach(prog.AttachTracepointOpts("syscalls", "sys_enter_openat", nil))
		}},
		{"Program.AttachPerfEvent", func() error { return attach(prog.AttachPerfEvent(-1)) }},
		{"Program.AttachPerfEventOpts", func() error { return attach(prog.AttachPerfEventOpts(-1, nil)) }},
		{"Program.AttachRawTracepoint", func() error { return attach(prog.AttachRawTracepoint("sys_enter")) }},
		{"Program.AttachRawTracepointOpts", func() error { return attach(prog.AttachRawTracepointOpts("sys_enter", nil)) }},
		{"Program.AttachKprobeMulti", func() error { return attach(prog.AttachKprobeMulti(nil)) }},
		{"Program.AttachUprobeMulti", func() error { return attach(prog.AttachUprobeMulti(-1, "/bin/true", "", nil)) }},
		{"Program.AttachUsdt", func() error { return attach(prog.AttachUsdt(-1, "/bin/true", "provider", "name", nil)) }},
		{"Program.AttachCgroup", func() error { return attach(prog.AttachCgroup(0)) }},
		{"Program.AttachCgroupOpts", func() error { return attach(prog.AttachCgroupOpts(0, nil)) }},
		{"Program.AttachNetns", func() error { return attach(prog.AttachNetns(0)) }},
		{"Program.AttachXDP", func() error { return attach(prog.AttachXDP(1)) }},
		{"Program.AttachTcx", func() error { return attach(prog.AttachTcx(1, nil)) }},
		{"Program.AttachNetkit", func() error { return attach(prog.AttachNetkit(1, nil)) }},
		{"Program.AttachNetfilter", func() error { return attach(prog.AttachNetfilter(nil)) }},
		{"Program.AttachSockmap", func() error { return attach(prog.AttachSockmap(0)) }},
		{"Program.AttachIter", func() error { return attach(prog.AttachIter(nil)) }},
		{"Program.AttachFreplace", func() error { return attach(prog.AttachFreplace(3, "xdp_pass")) }},
		{"Program.AttachTrace", func() error { return attach(prog.AttachTrace()) }},
		{"Program.AttachTraceOpts", func() error { return attach(prog.AttachTraceOpts(nil)) }},
		{"Program.AttachTracingMulti", func() error { return attach(prog.AttachTracingMulti("__x64_sys_getres?id", nil)) }},
		{"Program.AttachLsm", func() error { return attach(prog.AttachLsm()) }},
		{"Program.Attach", func() error { return attach(prog.Attach()) }},
		{"Map.Lookup", func() error { return counts.Lookup(buf[:4], buf, 0) }},
		{"Map.Update", func() error { return counts.Update(buf[:4], buf, 0) }},
		{"Map.Delete", func() error { return counts.Delete(buf[:4], 0) }},
		{"Map.LookupAndDelete", func() error { return counts.LookupAndDelete(buf[:4], buf, 0) }},
		{"Map.NextKey", func() error { return counts.NextKey(nil, buf[:4]) }},
		{"Map.SetInitialValue", func() error { return counts.SetInitialValue(buf) }},
		{"Map.SetPinPath", func() error { return counts.SetPinPath(&path) }},
		{"Map.Pin", func() error { return counts.Pin(&path) }},
		{"Map.Unpin", func() error { return counts.Unpin(&path) }},
		{"Map.ReuseFD", func() error { return counts.ReuseFD(0) }},
		{"Map.AttachStructOps", func() error { return attach(counts.AttachStructOps()) }},
		{"Map.AttachCgroupOpts", func() error { return attach(counts.AttachCgroupOpts(0, nil)) }},
		{"Map.SetMaxEntries", func() error { return counts.SetMaxEntries(8) }},
		{"Map.SetMapExtra", func() error { return counts.SetMapExtra(1) }},
		{"Map.SetNumaNode", func() error { return counts.SetNumaNode(0) }},
		{"Map.SetAutocreate", func() error { return counts.SetAutocreate(false) }},
		{"Map.SetAutoattach", func() error { return counts.SetAutoattach(false) }},
		{"Map.InnerMap", func() error {
			inner, err := counts.InnerMap()
			if inner != nil {
				return errors.New("returned a Map")
			}
			return err
		}},
		{"Map.SetInnerMapFD", func() error { return counts.SetInnerMapFD(0) }},
		{"Map.Info", func() error { _, err := counts.Info(); return err }},
		{"Link.UpdateProgram", func() error { return (*bpf.Link)(nil).UpdateProgram(prog) }},
		{"Link.UpdateMap", func() error { return (*bpf.Link)(nil).UpdateMap(counts) }},
	}
}

func checkClosedAccessors(t *testing.T, obj *bpf.Object, prog *bpf.Program, counts *bpf.Map) {
	t.Helper()

	if obj.Name() != "" || obj.Programs() != nil || obj.Maps() != nil {
		t.Errorf("Object after Close: Name %q, Programs %v, Maps %v", obj.Name(), obj.Programs(), obj.Maps())
	}
	if obj.Program("handle_open") != nil || obj.Map("counts") != nil {
		t.Error("lookup by name after Close returned a wrapper")
	}
	if obj.BTF() != nil {
		t.Error("BTF after Close is not nil")
	}
	if fd := obj.TokenFD(); fd != -1 {
		t.Errorf("TokenFD after Close = %d, want -1", fd)
	}
	if got := programMetaOf(prog); got != (programMeta{}) || prog.FD() != -1 || prog.Insns() != nil {
		t.Errorf("Program after Close = %+v, FD %d, %d insn bytes", got, prog.FD(), len(prog.Insns()))
	}
	if got := mapMetaOf(counts); got != (mapMeta{}) || counts.FD() != -1 || counts.IsPinned() ||
		counts.IsInternal() || counts.PinPath() != "" || counts.InitialValue() != nil {
		t.Errorf("Map after Close = %+v, FD %d, pinned %v, internal %v, pin path %q",
			got, counts.FD(), counts.IsPinned(), counts.IsInternal(), counts.PinPath())
	}
	checkZeroSetterAccessors(t, "after Close", prog, counts)
}

// checkZeroSetterAccessors fails the test unless the accessors of the
// program and map settings return zero values, as they do for a nil
// wrapper and after Close, and checks that SetAutoattach, which has no
// result, is a no-op there.
func checkZeroSetterAccessors(t *testing.T, when string, prog *bpf.Program, m *bpf.Map) {
	t.Helper()

	prog.SetAutoattach(true)
	logBuf, logSize := prog.LogBuf()
	if prog.Flags() != 0 || prog.Autoload() || prog.Autoattach() || prog.LogLevel() != 0 ||
		prog.LoadStrategy() != libbpf.BPF_PROG_LOAD_STRATEGY_DISABLED || logBuf != nil || logSize != 0 {
		t.Errorf("Program %s: flags %#x, autoload %v, autoattach %v, log level %d, strategy %d, log buffer %d bytes of size %d",
			when, prog.Flags(), prog.Autoload(), prog.Autoattach(), prog.LogLevel(), prog.LoadStrategy(), len(logBuf), logSize)
	}
	if m.Autocreate() || m.Autoattach() || m.MapExtra() != 0 || m.NumaNode() != 0 {
		t.Errorf("Map %s: autocreate %v, autoattach %v, map_extra %d, NUMA node %d",
			when, m.Autocreate(), m.Autoattach(), m.MapExtra(), m.NumaNode())
	}
}

// TestNilReceivers checks that nil wrappers do not panic: Close, Disconnect,
// Destroy and Program.SetAutoattach are no-ops, accessors return zero
// values, and the other methods pass nil to the core, which rejects it with
// its own error: EINVAL, and ENOENT for the object pin calls.
func TestNilReceivers(t *testing.T) {
	t.Parallel()

	var (
		obj  *bpf.Object
		prog *bpf.Program
		m    *bpf.Map
		link *bpf.Link
	)
	if err := obj.Close(); err != nil {
		t.Errorf("nil Object Close = %v", err)
	}
	link.Disconnect()
	link.Destroy()
	if obj.Name() != "" || obj.Programs() != nil || obj.Program("x") != nil || obj.BTF() != nil || obj.TokenFD() != -1 ||
		prog.FD() != -1 || m.FD() != -1 || m.PinPath() != "" || m.IsInternal() || m.InitialValue() != nil ||
		link.FD() != -1 || link.PinPath() != "" {
		t.Error("a nil wrapper accessor returned a non-zero value")
	}
	checkZeroSetterAccessors(t, "nil", prog, m)

	for name, err := range map[string]error{
		"Object.Load":          obj.Load(),
		"Program.Pin":          prog.Pin("/sys/fs/bpf/x"),
		"Map.Lookup":           m.Lookup(nil, nil, 0),
		"Map.Update":           m.Update(nil, nil, 0),
		"Map.Delete":           m.Delete(nil, 0),
		"Map.LookupAndDelete":  m.LookupAndDelete(nil, nil, 0),
		"Map.NextKey":          m.NextKey(nil, nil),
		"Map.SetInitialValue":  m.SetInitialValue(nil),
		"Link.UpdateProgram":   link.UpdateProgram(prog),
		"Program.AttachKprobe": func() error { _, err := prog.AttachKprobe(false, "x"); return err }(),
		"Program.AttachCgroup": func() error { _, err := prog.AttachCgroup(0); return err }(),
		"Program.AttachXDP":    func() error { _, err := prog.AttachXDP(1); return err }(),
		"Program.AttachTcx":    func() error { _, err := prog.AttachTcx(1, nil); return err }(),
		"Program.AttachNetkit": func() error { _, err := prog.AttachNetkit(1, nil); return err }(),
		"Program.AttachIter":   func() error { _, err := prog.AttachIter(nil); return err }(),
		"Program.AttachFreplace": func() error {
			_, err := prog.AttachFreplace(3, "xdp_pass")
			return err
		}(),
		"Program.AttachNetfilter": func() error {
			_, err := prog.AttachNetfilter(nil)
			return err
		}(),
		"Program.AttachKsyscall": func() error {
			_, err := prog.AttachKsyscall("getpid", nil)
			return err
		}(),
		"Program.AttachTracingMulti": func() error {
			_, err := prog.AttachTracingMulti("__x64_sys_getres?id", nil)
			return err
		}(),
		"Program.SetAttachTarget": prog.SetAttachTarget(3, "xdp_pass"),
		"Object.Prepare":          obj.Prepare(),
		"Program.Load":            prog.Load(),
		"Program.Clone": func() error {
			fd, err := prog.Clone(nil)
			if fd != -1 {
				return errors.New("returned a descriptor")
			}
			return err
		}(),
		"Program.SetType":               prog.SetType(libbpf.BPF_PROG_TYPE_XDP),
		"Program.SetExpectedAttachType": prog.SetExpectedAttachType(libbpf.BPF_XDP),
		"Program.SetFlags":              prog.SetFlags(0),
		"Program.AddFlags":              prog.AddFlags(libbpf.BPF_F_SLEEPABLE),
		"Program.ClearFlags":            prog.ClearFlags(libbpf.BPF_F_SLEEPABLE),
		"Program.SetInsns":              prog.SetInsns(nil),
		"Program.SetLogLevel":           prog.SetLogLevel(1),
		"Program.SetLogBuf":             prog.SetLogBuf(nil, 0),
		"Program.SetAutoload":           prog.SetAutoload(true),
		"Program.SetLoadStrategy":       prog.SetLoadStrategy(libbpf.BPF_PROG_LOAD_STRATEGY_AUTO),
		"Map.SetMaxEntries":             m.SetMaxEntries(8),
		"Map.SetMapExtra":               m.SetMapExtra(1),
		"Map.SetNumaNode":               m.SetNumaNode(0),
		"Map.SetAutocreate":             m.SetAutocreate(false),
		"Map.SetAutoattach":             m.SetAutoattach(false),
		"Map.SetInnerMapFD":             m.SetInnerMapFD(0),
		"Map.InnerMap": func() error {
			inner, err := m.InnerMap()
			if inner != nil {
				return errors.New("returned a Map")
			}
			return err
		}(),
		"Map.AttachCgroupOpts": func() error { _, err := m.AttachCgroupOpts(0, nil); return err }(),
		"Link.UpdateMap":       link.UpdateMap(m),
	} {
		var coreErr *libbpf.Error
		if !errors.As(err, &coreErr) || coreErr.Errno != syscall.EINVAL {
			t.Errorf("%s = %v, want the core EINVAL error", name, err)
		}
	}

	// The core's object pin calls refuse a nil object as unloaded.
	path := "/sys/fs/bpf/x"
	for name, err := range map[string]error{
		"Object.PinMaps":       obj.PinMaps(&path),
		"Object.UnpinMaps":     obj.UnpinMaps(nil),
		"Object.PinPrograms":   obj.PinPrograms(path),
		"Object.UnpinPrograms": obj.UnpinPrograms(path),
	} {
		checkCoreErrno(t, name, err, syscall.ENOENT)
	}

	checkNilDescriptorCalls(t, prog, m)
}

// checkNilDescriptorCalls checks the methods over a core call that takes
// descriptors: a nil Program or Map passes -1, which the core hands to the
// kernel, so each returns exactly the core's error for -1.
func checkNilDescriptorCalls(t *testing.T, prog *bpf.Program, m *bpf.Map) {
	t.Helper()

	info, err := m.Info()
	_, coreErr := libbpf.BpfMapInfoByFD(-1)
	if info != nil || coreErr == nil || !reflect.DeepEqual(err, coreErr) {
		t.Errorf("nil Map.Info = %+v, %v, want nil and the core's %v", info, err, coreErr)
	}
	err, coreErr = prog.BindMap(m), libbpf.BpfProgBindMap(-1, -1)
	if coreErr == nil || !reflect.DeepEqual(err, coreErr) {
		t.Errorf("nil Program.BindMap of a nil Map = %v, want the core's %v", err, coreErr)
	}
}

const mapCallsObject = progsDir + "/map_calls.bpf.o"

// bpffsDir makes a new directory on the bpffs at /sys/fs/bpf and removes it,
// with the pins left in it, when the test ends. It skips the test when
// /sys/fs/bpf is no bpffs or the kernel refuses the directory with EPERM or
// EACCES.
func bpffsDir(t *testing.T) string {
	t.Helper()

	var fs unix.Statfs_t
	if err := unix.Statfs("/sys/fs/bpf", &fs); err != nil || fs.Type != unix.BPF_FS_MAGIC {
		t.Skip("/sys/fs/bpf is no bpffs")
	}
	dir, err := os.MkdirTemp("/sys/fs/bpf", "gobpfgo_layer_")
	if err != nil {
		skipIfNotPermitted(t, "bpffs directory", err)
		t.Fatalf("make a bpffs directory: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// checkPinned fails the test unless each of names exists under dir when
// want is set, and none does when it is not.
func checkPinned(t *testing.T, what, dir string, names []string, want bool) {
	t.Helper()

	for _, name := range names {
		_, err := os.Stat(filepath.Join(dir, name))
		if exists := err == nil; exists != want {
			t.Errorf("%s: %s exists %v, want %v (%v)", what, name, exists, want, err)
		}
	}
}

// TestObjectPinMapsPrograms pins map_calls.bpf.o through the layer in a new
// bpffs directory. A prepared Object pins its maps with PinMaps, each at
// the directory and its map name with the dots turned into underscores,
// while PinPrograms is the core ENOENT until Load; UnpinMaps removes the
// pins. After Load PinPrograms is EINVAL, and undoes its pins, until
// Program.Load loads the MANUAL xdp_manual; then it pins every program and
// UnpinPrograms removes the pins. With a nil path, PinMaps pins only the
// maps with a stored pin path, there, and UnpinMaps removes those pins. It
// needs root and a bpffs at /sys/fs/bpf.
func TestObjectPinMapsPrograms(t *testing.T) {
	dir := bpffsDir(t)
	obj := openObject(t, mapCallsObject)
	prepareObject(t, obj)

	var mapPins, progPins []string
	for _, m := range obj.Maps() {
		mapPins = append(mapPins, strings.ReplaceAll(m.Name(), ".", "_"))
	}
	for _, p := range obj.Programs() {
		progPins = append(progPins, p.Name())
	}

	if err := obj.PinMaps(&dir); err != nil {
		t.Fatalf("PinMaps after Prepare: %v", err)
	}
	checkPinned(t, "after PinMaps", dir, mapPins, true)
	for _, m := range obj.Maps() {
		if !m.IsPinned() {
			t.Errorf("%s is not pinned after PinMaps", m.Name())
		}
	}
	checkCoreErrno(t, "PinPrograms after Prepare", obj.PinPrograms(dir), syscall.ENOENT)
	if err := obj.UnpinMaps(&dir); err != nil {
		t.Fatalf("UnpinMaps: %v", err)
	}
	checkPinned(t, "after UnpinMaps", dir, mapPins, false)

	if err := obj.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	checkCoreErrno(t, "PinPrograms with xdp_manual unloaded", obj.PinPrograms(dir), syscall.EINVAL)
	checkPinned(t, "after the failed PinPrograms", dir, progPins, false)
	if err := obj.Program("xdp_manual").Load(); err != nil {
		t.Fatalf("Program.Load of xdp_manual: %v", err)
	}
	if err := obj.PinPrograms(dir); err != nil {
		t.Fatalf("PinPrograms: %v", err)
	}
	checkPinned(t, "after PinPrograms", dir, progPins, true)
	if err := obj.UnpinPrograms(dir); err != nil {
		t.Fatalf("UnpinPrograms: %v", err)
	}
	checkPinned(t, "after UnpinPrograms", dir, progPins, false)

	stored := filepath.Join(dir, "stored_counts")
	for _, m := range obj.Maps() {
		var path *string
		if m.Name() == "counts" {
			path = &stored
		}
		if err := m.SetPinPath(path); err != nil {
			t.Fatalf("SetPinPath on %s: %v", m.Name(), err)
		}
	}
	if err := obj.PinMaps(nil); err != nil {
		t.Fatalf("PinMaps(nil): %v", err)
	}
	checkPinned(t, "after PinMaps(nil)", dir, []string{"stored_counts"}, true)
	checkPinned(t, "after PinMaps(nil)", dir, mapPins, false)
	if err := obj.UnpinMaps(nil); err != nil {
		t.Fatalf("UnpinMaps(nil): %v", err)
	}
	checkPinned(t, "after UnpinMaps(nil)", dir, []string{"stored_counts"}, false)
}
