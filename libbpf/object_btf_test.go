// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"runtime"
	"slices"
	"testing"

	objelf "github.com/gobpfgo/gobpfgo/internal/elf"
	"golang.org/x/sys/unix"
)

// The tests in this file check the open's object BTF, as
// bpf_object__init_btf decides it, the sections bpf_object__elf_collect
// refuses, and btf__load_vmlinux_btf's messages for a kernel without BTF.
// Each input's errno, error log and printed messages are the ones a scratch
// harness linked against the pinned libbpf gave for the same bytes. Like
// capturePrints, the tests replace the process-wide print function and must
// not run in parallel.

// btfMissingWarning is libbpf's warning for a kernel without BTF at its sysfs
// path.
const btfMissingWarning = "kernel BTF is missing at '/sys/kernel/btf/vmlinux', was CONFIG_DEBUG_INFO_BTF enabled?\n"

// vmlinuxBTFNotFoundLog is the error log of an object whose kernel BTF is
// neither in sysfs nor in a vmlinux image on disk: libbpf's two messages
// after the missing-sysfs warning, which it prints and the port does not.
const vmlinuxBTFNotFoundLog = "failed to find valid kernel BTF\nError loading vmlinux BTF: -ESRCH"

// vmlinuxImageRoots are the directories that hold every vmlinux image
// btf__load_vmlinux_btf searches; /lib/modules may be a link into /usr/lib.
var vmlinuxImageRoots = []string{"/boot", "/lib/modules", "/usr/lib/modules", "/usr/lib/debug"}

// synthLoadableOutput returns the writer input of synthObject, an object
// without BTF, with a program libbpf opens and the verifier accepts: a
// global function, which libbpf requires of a program, that loads .rodata+4
// into r1, sets r0 to 0 and exits.
func synthLoadableOutput() objelf.Output {
	out := synthOutput([]byte{1, 2, 3, 4, 5, 6, 7, 8}, 8, 8, "counter")
	insns := synthInsns(4)
	movR0 := []byte{0xb7, 0, 0, 0, 0, 0, 0, 0}
	out.Sections[synthProg-1].Data = slices.Concat(insns[:2*bpfInsnSize], movR0, insns[2*bpfInsnSize:])
	for i := range out.Symbols {
		if out.Symbols[i].Name == "prog" {
			out.Symbols[i].Info = elf.ST_INFO(elf.STB_GLOBAL, elf.STT_FUNC)
			out.Symbols[i].Size = 4 * bpfInsnSize
		}
	}
	return out
}

// synthObjectWith marshals synthLoadableOutput with the sections extra after
// its own, so synthObject's section indices stay as they are.
func synthObjectWith(t *testing.T, extra ...objelf.OutputSection) []byte {
	t.Helper()

	out := synthLoadableOutput()
	out.Sections = append(out.Sections, extra...)
	return marshalSynth(t, out)
}

// dataSection returns a non-executable SHT_PROGBITS section name that holds
// data.
func dataSection(name string, data []byte) objelf.OutputSection {
	return objelf.OutputSection{Name: name, Type: elf.SHT_PROGBITS, Flags: elf.SHF_ALLOC, Addralign: 1, Data: data}
}

// withSectionPatch returns a copy of the ELF image data whose first section
// named name has its bytes changed in place by patch.
func withSectionPatch(t *testing.T, data []byte, name string, patch func(sec []byte)) []byte {
	t.Helper()

	f, err := elf.NewFile(bytes.NewReader(data))
	mustSucceed(t, "parse ELF", err)
	sec := f.Section(name)
	if sec == nil {
		t.Fatalf("no %s section", name)
	}
	out := bytes.Clone(data)
	patch(out[sec.Offset : sec.Offset+sec.Size])
	return out
}

// withBadMagic returns a copy of the ELF image data whose section name starts
// with two zero bytes where the BTF magic is, which libbpf's btf__new and
// btf_ext__new refuse with EINVAL.
func withBadMagic(t *testing.T, data []byte, name string) []byte {
	t.Helper()
	return withSectionPatch(t, data, name, func(sec []byte) { sec[0], sec[1] = 0, 0 })
}

// BTF and .BTF.ext header fields the tests patch: the version and flags
// bytes, and the .BTF.ext header length and the offsets of its function and
// line info, relative to the end of the header.
const (
	btfHdrVersion   = 2
	btfHdrFlags     = 3
	extHdrLen       = 4
	extFuncInfoOff  = 8
	extLineInfoOff  = 16
	extShortHdrSize = 24
)

// shortExtHeader rewrites the 32-byte .BTF.ext header sec as libbpf's
// shortest valid one, 24 bytes without the CO-RE relocation fields: the
// function and line info offsets grow by the 8 bytes the data now starts
// earlier, so they still find their records.
func shortExtHeader(sec []byte) {
	le := binary.LittleEndian
	le.PutUint32(sec[extHdrLen:], extShortHdrSize)
	for _, off := range []int{extFuncInfoOff, extLineInfoOff} {
		le.PutUint32(sec[off:], le.Uint32(sec[off:])+8)
	}
}

// openWithPrints opens data and returns the object, which the test's cleanup
// closes, the messages the open printed and its error.
func openWithPrints(t *testing.T, data []byte) (*BpfObject, []printedMsg, error) {
	t.Helper()

	var obj *BpfObject
	var err error
	msgs := capturePrints(t, func() { obj, err = BpfObjectOpenMem(data, nil) })
	if obj != nil {
		t.Cleanup(func() { BpfObjectClose(obj) })
	}
	return obj, msgs, err
}

// checkOpenRefused requires err to be an open error with errno and log, and
// the open to have printed nothing, since a refused open carries libbpf's
// messages in the error.
func checkOpenRefused(t *testing.T, obj *BpfObject, msgs []printedMsg, err error, errno unix.Errno, log string) {
	t.Helper()

	var e *Error
	if obj != nil || !errors.As(err, &e) {
		t.Fatalf("open = %v, %v; want an *Error", obj, err)
	}
	if e.Op != "bpf_object__open" || e.Errno != errno || e.Log != log {
		t.Errorf("open error = %s, %d, %q; want bpf_object__open, %d, %q", e.Op, e.Errno, e.Log, errno, log)
	}
	checkPrints(t, msgs, nil)
}

// checkMapsWithoutBTF requires obj, an object without BTF, to have maps,
// none with BTF types or BPF_F_MMAPABLE: libbpf makes the global data maps
// without BTF and so does not map them into the process.
func checkMapsWithoutBTF(t *testing.T, obj *BpfObject) {
	t.Helper()

	if len(obj.maps) == 0 {
		t.Fatal("object has no maps")
	}
	for _, m := range obj.maps {
		if m.btfKeyTypeID != 0 || m.btfValueTypeID != 0 || m.mapFlags&unix.BPF_F_MMAPABLE != 0 {
			t.Errorf("map %s: BTF key %d, value %d, flags %#x; want no BTF types and no BPF_F_MMAPABLE",
				m.name, m.btfKeyTypeID, m.btfValueTypeID, m.mapFlags)
		}
	}
}

// loadWithoutBTFRecords loads obj and returns the kernel's information on its
// program prog, which the load sends without function or line records.
// Without privileges it skips.
func loadWithoutBTFRecords(t *testing.T, obj *BpfObject, prog string) *BpfProgInfo {
	t.Helper()

	if err := BpfObjectLoad(obj); err != nil {
		skipIfNotPermitted(t, err)
		t.Fatalf("load: %v", err)
	}
	info, err := BpfProgramInfo(BpfObjectFindProgramByName(obj, prog))
	mustSucceed(t, "program info", err)
	if info.NrLineInfo != 0 {
		t.Errorf("program %s has %d line records, want none", prog, info.NrLineInfo)
	}
	return info
}

// checkLoadWithoutBTF loads obj, an object without BTF, and requires the
// kernel to hold no object BTF for it and its program prog to have no BTF id.
func checkLoadWithoutBTF(t *testing.T, obj *BpfObject, prog string) {
	t.Helper()

	info := loadWithoutBTFRecords(t, obj, prog)
	if obj.btfFD != -1 {
		t.Errorf("object BTF fd = %d, want -1", obj.btfFD)
	}
	if info.BtfID != 0 {
		t.Errorf("program %s BTF id = %d, want 0", prog, info.BtfID)
	}
}

// TestOpenWithoutBTF opens an object without .BTF and without struct_ops or
// .maps sections, which libbpf opens silently without BTF: BpfObjectBTF is
// nil, its .rodata and .bss maps have no BTF types, and its program loads
// without BTF.
func TestOpenWithoutBTF(t *testing.T) {
	obj, msgs, err := openWithPrints(t, synthObjectWith(t))
	mustSucceed(t, "open", err)
	checkPrints(t, msgs, nil)
	if BpfObjectBTF(obj) != nil {
		t.Error("BpfObjectBTF returned a table for an object without .BTF")
	}
	checkMapsWithoutBTF(t, obj)
	checkLoadWithoutBTF(t, obj, "prog")
}

// TestOpenCorruptBTF opens objects whose .BTF does not parse and that need no
// BTF: the synthetic object with a zeroed .BTF and global_data.bpf.o with a
// broken magic. Each opens with libbpf's warning, without BTF and, for the
// second, without its .BTF.ext and no second message, since libbpf stops
// before it; the program loads without BTF.
func TestOpenCorruptBTF(t *testing.T) {
	for _, tc := range []struct {
		name, prog string
		data       []byte
	}{
		{"synthetic", "prog", synthObjectWith(t, dataSection(".BTF", make([]byte, 24)))},
		{"global_data.bpf.o", "handle_global", withBadMagic(t, readProg(t, "global_data.bpf.o"), ".BTF")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			obj, msgs, err := openWithPrints(t, tc.data)
			mustSucceed(t, "open", err)
			checkPrints(t, msgs, []printedMsg{warnMsg("Error loading ELF section .BTF: -EINVAL.\n")})
			if BpfObjectBTF(obj) != nil || obj.elf.BTFExt != nil {
				t.Error("the object kept its .BTF or .BTF.ext")
			}
			checkMapsWithoutBTF(t, obj)
			checkLoadWithoutBTF(t, obj, tc.prog)
		})
	}
}

// TestOpenCorruptBTFExt opens global_data.bpf.o, which needs no BTF, with a
// .BTF.ext that libbpf's btf_ext__new refuses: a broken magic, EINVAL, and
// nonzero header flags, EOPNOTSUPP. libbpf warns and drops the .BTF.ext and
// keeps the BTF, so the object BTF loads and the program has no line
// records.
func TestOpenCorruptBTFExt(t *testing.T) {
	globalData := readProg(t, "global_data.bpf.o")
	for _, tc := range []struct {
		name, errstr string
		data         []byte
	}{
		{"magic", "-EINVAL", withBadMagic(t, globalData, ".BTF.ext")},
		{"flags", "-EOPNOTSUPP", withSectionPatch(t, globalData, ".BTF.ext", func(b []byte) { b[btfHdrFlags] = 1 })},
	} {
		t.Run(tc.name, func(t *testing.T) {
			obj, msgs, err := openWithPrints(t, tc.data)
			mustSucceed(t, "open", err)
			checkPrints(t, msgs, []printedMsg{warnMsg("Error loading ELF section .BTF.ext: " + tc.errstr + ". Ignored and continue.\n")})
			if BpfObjectBTF(obj) == nil {
				t.Fatal("the object lost its BTF")
			}
			if obj.elf.BTFExt != nil {
				t.Error("the object kept its .BTF.ext")
			}

			loadWithoutBTFRecords(t, obj, "handle_global")
			if obj.btfFD < 0 {
				t.Errorf("object BTF fd = %d, want the loaded BTF", obj.btfFD)
			}
		})
	}
}

// TestOpenBTFExtIgnored opens objects whose .BTF.ext libbpf drops without a
// message: global_data.bpf.o with its .BTF.ext retyped SHT_STRTAB, which
// the open ignores, and the synthetic object with a .BTF.ext and no .BTF.
func TestOpenBTFExtIgnored(t *testing.T) {
	strtabExt, _ := withSectionType(t, readProg(t, "global_data.bpf.o"), ".BTF.ext", elf.SHT_STRTAB)
	for _, tc := range []struct {
		name    string
		data    []byte
		withBTF bool
	}{
		{"string table", strtabExt, true},
		{"without .BTF", synthObjectWith(t, dataSection(".BTF.ext", make([]byte, 40))), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			obj, msgs, err := openWithPrints(t, tc.data)
			mustSucceed(t, "open", err)
			checkPrints(t, msgs, nil)
			if got := BpfObjectBTF(obj) != nil; got != tc.withBTF {
				t.Errorf("object has BTF: %v, want %v", got, tc.withBTF)
			}
			if obj.elf.BTFExt != nil {
				t.Error("the object kept its .BTF.ext")
			}
		})
	}
}

// TestOpenBTFHeadersLibbpfTakes opens objects whose BTF headers libbpf takes
// although the port's parsers used to refuse them: global_data.bpf.o with
// BTF version 2, which btf_parse_hdr does not check, and kprobe.bpf.o with
// a 24-byte .BTF.ext header, which has no CO-RE relocation fields. Both keep
// their BTF and .BTF.ext silently, and kprobe.bpf.o's program loads with
// its line records.
func TestOpenBTFHeadersLibbpfTakes(t *testing.T) {
	version2 := withSectionPatch(t, readProg(t, "global_data.bpf.o"), ".BTF", func(b []byte) { b[btfHdrVersion] = 2 })
	obj, msgs, err := openWithPrints(t, version2)
	mustSucceed(t, "open with BTF version 2", err)
	checkPrints(t, msgs, nil)
	if BpfObjectBTF(obj) == nil || obj.elf.BTFExt == nil {
		t.Error("BTF version 2: the object lost its BTF or .BTF.ext")
	}

	obj, msgs, err = openWithPrints(t, withSectionPatch(t, readProg(t, "kprobe.bpf.o"), ".BTF.ext", shortExtHeader))
	mustSucceed(t, "open with a 24-byte .BTF.ext header", err)
	checkPrints(t, msgs, nil)
	if BpfObjectBTF(obj) == nil || obj.elf.BTFExt == nil {
		t.Fatal("24-byte .BTF.ext header: the object lost its BTF or .BTF.ext")
	}
	if err := BpfObjectLoad(obj); err != nil {
		skipIfNotPermitted(t, err)
		t.Fatalf("load: %v", err)
	}
	info, err := BpfProgramInfo(BpfObjectFindProgramByName(obj, "handle_open"))
	mustSucceed(t, "program info", err)
	if info.NrLineInfo == 0 {
		t.Error("the program has no line records")
	}
}

// TestOpenBTFRequired opens objects that need their BTF, for a .maps or
// struct_ops section, without a .BTF or with a .BTF or .BTF.ext that does
// not parse. libbpf refuses each with ENOENT for a missing .BTF, a .BTF of
// a type the open ignores included, EOPNOTSUPP for a .BTF.ext header with
// flags or another version, and EINVAL for a bad magic or a .BTF.ext header
// with no data after it, after its warnings; the port carries them in the
// log.
func TestOpenBTFRequired(t *testing.T) {
	const required = "BTF is required, but is missing or corrupted."
	const badBTF = "Error loading ELF section .BTF: -EINVAL.\n" + required
	const badExt = "Error loading ELF section .BTF.ext: -EINVAL. Ignored and continue.\n" + required

	kprobe := readProg(t, "kprobe.bpf.o")
	stOps := readProg(t, "struct_ops.bpf.o")
	strtabBTF, _ := withSectionType(t, kprobe, ".BTF", elf.SHT_STRTAB)
	withExt := func(patch func([]byte)) []byte { return withSectionPatch(t, kprobe, ".BTF.ext", patch) }
	extErr := func(errstr string) string {
		return "Error loading ELF section .BTF.ext: " + errstr + ". Ignored and continue.\n" + required
	}
	for _, tc := range []struct {
		name  string
		data  []byte
		errno unix.Errno
		log   string
	}{
		{".maps without .BTF", synthObjectWith(t, dataSection(".maps", make([]byte, 8))), unix.ENOENT, required},
		{".struct_ops without .BTF", synthObjectWith(t, dataSection(".struct_ops", make([]byte, 8))), unix.ENOENT, required},
		{"?.struct_ops.link without .BTF", synthObjectWith(t, dataSection("?.struct_ops.link", make([]byte, 8))), unix.ENOENT, required},
		{"kprobe.bpf.o .BTF", withBadMagic(t, kprobe, ".BTF"), unix.EINVAL, badBTF},
		{"struct_ops.bpf.o .BTF", withBadMagic(t, stOps, ".BTF"), unix.EINVAL, badBTF},
		{"kprobe.bpf.o .BTF.ext", withBadMagic(t, kprobe, ".BTF.ext"), unix.EINVAL, badExt},
		{"struct_ops.bpf.o .BTF.ext", withBadMagic(t, stOps, ".BTF.ext"), unix.EINVAL, badExt},
		{"kprobe.bpf.o .BTF string table", strtabBTF, unix.ENOENT, required},
		{"kprobe.bpf.o .BTF.ext flags", withExt(func(b []byte) { b[btfHdrFlags] = 1 }), unix.EOPNOTSUPP, extErr("-EOPNOTSUPP")},
		{"kprobe.bpf.o .BTF.ext version", withExt(func(b []byte) { b[btfHdrVersion] = 2 }), unix.EOPNOTSUPP, extErr("-EOPNOTSUPP")},
		{"kprobe.bpf.o .BTF.ext without data", withExt(func(b []byte) { binary.LittleEndian.PutUint32(b[extHdrLen:], uint32(len(b))) }), unix.EINVAL, badExt},
	} {
		t.Run(tc.name, func(t *testing.T) {
			obj, msgs, err := openWithPrints(t, tc.data)
			checkOpenRefused(t, obj, msgs, err, tc.errno, tc.log)
		})
	}
}

// TestLibbpfNeedsBTF checks which sections make the object BTF mandatory: a
// .maps section of any type the open does not ignore, and a struct_ops
// section as bpf_object__elf_collect records it, a non-empty,
// non-executable SHT_PROGBITS section with one of the four names.
func TestLibbpfNeedsBTF(t *testing.T) {
	data := func(name string) objelf.Section {
		return objelf.Section{Name: name, Type: elf.SHT_PROGBITS, Size: 8, Data: make([]byte, 8)}
	}
	with := func(name string, change func(*objelf.Section)) objelf.Section {
		sec := data(name)
		change(&sec)
		return sec
	}
	for _, tc := range []struct {
		name          string
		sec           objelf.Section
		stOps, needed bool
	}{
		{"code", with("kprobe/x", func(s *objelf.Section) { s.Flags = elf.SHF_EXECINSTR }), false, false},
		{".maps", data(".maps"), false, true},
		{".maps without data", with(".maps", func(s *objelf.Section) { s.Type, s.Size, s.Data = elf.SHT_NOBITS, 0, nil }), false, true},
		{".maps string table", with(".maps", func(s *objelf.Section) { s.Type = elf.SHT_STRTAB }), false, false},
		{".struct_ops", data(".struct_ops"), true, true},
		{"?.struct_ops", data("?.struct_ops"), true, true},
		{".struct_ops.link", data(".struct_ops.link"), true, true},
		{"?.struct_ops.link", data("?.struct_ops.link"), true, true},
		{"??.struct_ops", data("??.struct_ops"), false, false},
		{"empty .struct_ops", with(".struct_ops", func(s *objelf.Section) { s.Size, s.Data = 0, nil }), false, false},
		{".struct_ops without data", with(".struct_ops", func(s *objelf.Section) { s.Type, s.Data = elf.SHT_NOBITS, nil }), false, false},
		{"executable .struct_ops", with(".struct_ops", func(s *objelf.Section) { s.Flags = elf.SHF_EXECINSTR }), false, false},
	} {
		e := &objelf.Object{Sections: []objelf.Section{{}, tc.sec}}
		if got := elfHasStructOps(e); got != tc.stOps {
			t.Errorf("%s: elfHasStructOps = %v, want %v", tc.name, got, tc.stOps)
		}
		if got := libbpfNeedsBTF(e); got != tc.needed {
			t.Errorf("%s: libbpfNeedsBTF = %v, want %v", tc.name, got, tc.needed)
		}
	}
}

// TestOpenExternWithoutBTF opens the synthetic object, which has no BTF,
// with an extern symbol: libbpf looks the extern up in the missing BTF and
// fails the open with ESRCH and its message, the errno as a negative
// number.
func TestOpenExternWithoutBTF(t *testing.T) {
	out := synthLoadableOutput()
	out.Symbols = append(out.Symbols, objelf.OutputSymbol{Name: "missing", Info: elf.ST_INFO(elf.STB_GLOBAL, elf.STT_NOTYPE)})

	obj, msgs, err := openWithPrints(t, marshalSynth(t, out))
	var e *Error
	if obj != nil || !errors.As(err, &e) || e.Errno != unix.ESRCH {
		t.Fatalf("open = %v, %v; want ESRCH", obj, err)
	}
	if want := "failed to find BTF for extern 'missing': -3"; e.Log != want {
		t.Errorf("log = %q, want %q", e.Log, want)
	}
	checkPrints(t, msgs, nil)
}

// TestOpenLegacyMapsSection opens the synthetic object with a legacy "maps"
// section, which libbpf refuses with EOPNOTSUPP and its warning.
func TestOpenLegacyMapsSection(t *testing.T) {
	obj, msgs, err := openWithPrints(t, synthObjectWith(t, dataSection("maps", make([]byte, 20))))
	checkOpenRefused(t, obj, msgs, err, unix.EOPNOTSUPP,
		"elf: legacy map definitions in 'maps' section are not supported by libbpf v1.0+")
}

// TestOpenVersionSectionRefused opens the synthetic object with a "version"
// section of 3 bytes before a section libbpf would refuse or that would
// need the missing BTF: libbpf's collection stops at the version with
// LIBBPF_ERRNO__FORMAT, before the other section and before the BTF, so
// nothing is printed either.
func TestOpenVersionSectionRefused(t *testing.T) {
	version := dataSection("version", []byte{1, 2, 3})
	for _, tc := range []struct {
		name  string
		after objelf.OutputSection
	}{
		{"legacy maps", dataSection("maps", make([]byte, 20))},
		{".maps without .BTF", dataSection(".maps", make([]byte, 8))},
		{"corrupt .BTF", dataSection(".BTF", make([]byte, 24))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			obj, msgs, err := openWithPrints(t, synthObjectWith(t, version, tc.after))
			checkOpenRefused(t, obj, msgs, err, libbpfErrnoFormat, "invalid kver section")
		})
	}
}

// TestOpenRelSectionRefused opens kprobe.bpf.o with its program's relocation
// section changed as libbpf's collection refuses it with
// LIBBPF_ERRNO__FORMAT and no message: entries of 24, 8 and 0 bytes, and a
// target index at or past the section count, up to 2^32-1, which libbpf
// reads as -1 and still refuses, comparing it with an unsigned count.
func TestOpenRelSectionRefused(t *testing.T) {
	const rel = ".relkprobe/do_sys_openat2"
	kprobe := readProg(t, "kprobe.bpf.o")
	f, err := elf.NewFile(bytes.NewReader(kprobe))
	mustSucceed(t, "parse kprobe.bpf.o", err)
	count := uint32(len(f.Sections))

	withEntsize := func(size uint32) []byte {
		data, _ := withSectionHeaderWord(t, kprobe, rel, shEntsizeOff, size)
		return data
	}
	withInfo := func(info uint32) []byte {
		data, _ := withSectionInfo(t, kprobe, rel, info)
		return data
	}
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"24-byte entries", withEntsize(24)},
		{"8-byte entries", withEntsize(8)},
		{"0-byte entries", withEntsize(0)},
		{"target at the section count", withInfo(count)},
		{"target at 2^31-1", withInfo(1<<31 - 1)},
		{"target at 2^32-1", withInfo(1<<32 - 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			obj, msgs, err := openWithPrints(t, tc.data)
			checkOpenRefused(t, obj, msgs, err, libbpfErrnoFormat, "")
		})
	}
}

// TestBtfParseShortRelEntries parses kprobe.bpf.o with 8-byte entries in its
// program's relocation section, which the open refuses: a BTF file parse
// reads no relocations, so it takes the file, as btf_parse_elf does.
func TestBtfParseShortRelEntries(t *testing.T) {
	data, _ := withSectionHeaderWord(t, readProg(t, "kprobe.bpf.o"), ".relkprobe/do_sys_openat2", shEntsizeOff, 8)
	table, err := BtfParse(writeTemp(t, "short_rel.bpf.o", data))
	mustSucceed(t, "BtfParse", err)
	if BtfTypeCnt(table) < 2 {
		t.Errorf("BtfTypeCnt = %d, want the object's types", BtfTypeCnt(table))
	}
}

// withoutKernelBTF runs fn as withHiddenDirs does with /sys/kernel/btf and
// every vmlinux image root hidden, so the kernel has no BTF libbpf finds.
func withoutKernelBTF(fn func()) error {
	return withHiddenDirs(append([]string{kernelBTFDir}, vmlinuxImageRoots...), fn)
}

// withHiddenDirs runs fn on a thread of its own in a new mount namespace
// where an empty tmpfs hides each of dirs that exists, so every file fn opens
// under them is missing, and returns the error of the namespace setup. The
// mounts are made private first, so the tmpfs never reaches the caller's
// namespace, and the thread is never unlocked, so it exits with the
// namespace when fn returns. The kernel BTF lookup is cached for the
// process, so a caller that looks it up in fn forgets it first, as
// forgetVmlinuxBTF does.
func withHiddenDirs(dirs []string, fn func()) error {
	errc := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
			errc <- fmt.Errorf("unshare the mount namespace: %w", err)
			return
		}
		if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
			errc <- fmt.Errorf("make the mounts private: %w", err)
			return
		}
		for _, dir := range dirs {
			if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err := unix.Mount("tmpfs", dir, "tmpfs", 0, ""); err != nil {
				errc <- fmt.Errorf("hide %s: %w", dir, err)
				return
			}
		}
		fn()
		errc <- nil
	}()
	return <-errc
}

// forgetVmlinuxBTF makes the next kernel BTF lookup search again, and so the
// first one after the test, which then no longer sees its mount namespace.
func forgetVmlinuxBTF(t *testing.T) {
	vmlinuxBTFCache = new(kernelBTFCache)
	t.Cleanup(func() { vmlinuxBTFCache = new(kernelBTFCache) })
}

// skipWithoutMountNamespace skips the test when setupErr says the caller
// may not make a mount namespace, and fails it on any other setup error.
func skipWithoutMountNamespace(t *testing.T, setupErr error) {
	t.Helper()

	if errors.Is(setupErr, unix.EPERM) {
		t.Skipf("no mount namespace: %v", setupErr)
	}
	mustSucceed(t, "make the mount namespace", setupErr)
}

// TestPrintVmlinuxBTFMissing prepares fentry.bpf.o, whose programs need the
// kernel BTF, and core.bpf.o, whose CO-RE relocations do, with the kernel
// BTF and the vmlinux images on disk hidden. Each prepare prints libbpf's
// missing-sysfs warning, which libbpf prints before it searches the images,
// and fails with ESRCH from the step that reads the kernel BTF, as libbpf's
// does once the search finds no image, with libbpf's two later messages in
// the error and not printed. It needs root.
func TestPrintVmlinuxBTFMissing(t *testing.T) {
	for _, name := range []string{"fentry.bpf.o", "core.bpf.o"} {
		t.Run(name, func(t *testing.T) {
			obj, err := BpfObjectOpenFile(progsDir+"/"+name, nil)
			mustSucceed(t, "open", err)
			defer BpfObjectClose(obj)

			forgetVmlinuxBTF(t)
			var prepErr, setupErr error
			msgs := capturePrints(t, func() {
				setupErr = withoutKernelBTF(func() { prepErr = BpfObjectPrepare(obj) })
			})
			skipWithoutMountNamespace(t, setupErr)
			var e *Error
			if !errors.As(prepErr, &e) || e.Op != "bpf_object__load_vmlinux_btf" || e.Errno != unix.ESRCH || e.Log != vmlinuxBTFNotFoundLog {
				t.Errorf("prepare = %v, want bpf_object__load_vmlinux_btf with ESRCH and log %q", prepErr, vmlinuxBTFNotFoundLog)
			}
			checkPrints(t, msgs, []printedMsg{warnMsg(btfMissingWarning)})
		})
	}
}
