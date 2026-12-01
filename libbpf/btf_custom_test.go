// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	"golang.org/x/sys/unix"
)

// customTargetObj is the custom BTF of the BtfCustomPath tests: a pt_regs
// whose sp is at offset 8.
const customTargetObj = "core_custom_target.bpf.o"

// customTargetSPOff is the byte offset of sp in customTargetObj's pt_regs.
const customTargetSPOff = 8

// btfCustomFixture is the btf-custom oracle's output.
type btfCustomFixture struct {
	Kernel    string             `json:"kernel"`
	Object    string             `json:"object"`
	Target    string             `json:"target"`
	LoadErrno int32              `json:"load_errno"`
	Programs  []btfCustomProgram `json:"programs"`
	Cases     []btfCustomCase    `json:"cases"`
}

// btfCustomProgram is a program of btf_custom.bpf.o after libbpf's load,
// with the final instructions of handle_regs.
type btfCustomProgram struct {
	Name   string `json:"name"`
	Loaded bool   `json:"loaded"`
	Insns  string `json:"insns"`
}

// btfCustomCase is the open and load errno of one custom path case; the
// load errno is absent when the open failed.
type btfCustomCase struct {
	Name      string `json:"name"`
	Object    string `json:"object"`
	OpenErrno int32  `json:"open_errno"`
	LoadErrno *int32 `json:"load_errno"`
}

// btfCustomCasePaths gives the custom path of each oracle case, built as the
// oracle builds it, from the progs directory.
var btfCustomCasePaths = map[string]string{
	"missing":       progsDir + "/gobpfgo-missing.btf",
	"empty":         "",
	"directory":     progsDir + "/.",
	"not-elf":       progsDir + "/core_custom_target.c",
	"no-btf":        progsDir + "/usdt_target",
	"no-core":       progsDir + "/gobpfgo-missing.btf",
	"name-too-long": strings.Repeat("a", unix.PathMax-1),
	"path-too-long": strings.Repeat("a", unix.PathMax),
}

// loadBtfCustomFixture reads btf-custom.json.
func loadBtfCustomFixture(t *testing.T) btfCustomFixture {
	t.Helper()

	var f btfCustomFixture
	readOracleJSON(t, "btf-custom.json", &f)
	return f
}

// openCustom opens the object name from testdata/progs with BtfCustomPath
// set to path until the test ends.
func openCustom(t *testing.T, name, path string) *BpfObject {
	t.Helper()
	return openProgOpts(t, name, &BpfObjectOpenOpts{BtfCustomPath: &path})
}

// customRelocatedInsns returns the CO-RE relocated instructions of every
// program of obj against the targets the load would use.
func customRelocatedInsns(t *testing.T, obj *BpfObject) (map[*BpfProgram][]byte, []*btf.Spec) {
	t.Helper()

	ext, kernels, err := objectCoreRelocations(obj)
	if err != nil {
		t.Fatalf("objectCoreRelocations: %v", err)
	}
	insns, err := coreRelocatedInsns(obj, ext, kernels)
	if err != nil {
		t.Fatalf("relocateCore: %v", err)
	}
	return insns, kernels
}

// fixtureInsns returns the decoded instructions of the named program of f.
func (f btfCustomFixture) fixtureInsns(t *testing.T, name string) []byte {
	t.Helper()

	for _, p := range f.Programs {
		if p.Name == name {
			insns, err := hex.DecodeString(p.Insns)
			if err != nil {
				t.Fatalf("%s instructions: %v", name, err)
			}
			return insns
		}
	}
	t.Fatalf("fixture has no program %s", name)
	return nil
}

// TestBtfCustomPathRelocation opens btf_custom.bpf.o with
// core_custom_target.bpf.o as its custom BTF and checks that the CO-RE
// relocation targets that file alone, so handle_regs reads sp at the custom
// offset 8, where no kernel has it, with the instructions libbpf's load
// produced. It needs no privileges: the relocation runs before the load
// reaches the kernel.
func TestBtfCustomPathRelocation(t *testing.T) {
	f := loadBtfCustomFixture(t)
	obj := openCustom(t, f.Object, progsDir+"/"+f.Target)

	insns, kernels := customRelocatedInsns(t, obj)
	if len(kernels) != 1 || kernels[0].Find("pt_regs", btf.KindStruct) == nil {
		t.Fatalf("CO-RE targets %d BTFs, want only the custom one with pt_regs", len(kernels))
	}
	regs := BpfObjectFindProgramByName(obj, "handle_regs")
	got := insns[regs]
	if want := f.fixtureInsns(t, "handle_regs"); !bytes.Equal(got, want) {
		t.Errorf("handle_regs instructions\n got %x\nwant %x", got, want)
	}
	if off := decodeBpfInsn(got).Off; off != customTargetSPOff {
		t.Errorf("handle_regs reads sp at %d, want %d", off, customTargetSPOff)
	}
}

// TestBtfCustomPathRawBTF writes a raw BTF blob whose pt_regs has sp at
// offset 16 and opens core_kernel.bpf.o with it as the custom BTF: the
// relocation reads the raw file and resolves to 16. It needs no privileges.
func TestBtfCustomPathRawBTF(t *testing.T) {
	path := filepath.Join(t.TempDir(), "regs.btf")
	writeRegsBTF(t, path, binary.NativeEndian, 16)

	obj := openCustom(t, "core_kernel.bpf.o", path)
	insns, _ := customRelocatedInsns(t, obj)
	regs := BpfObjectFindProgramByName(obj, "handle_regs")
	if off := decodeBpfInsn(insns[regs]).Off; off != 16 {
		t.Errorf("handle_regs reads sp at %d, want 16", off)
	}
}

// writeRegsBTF writes to path a raw BTF blob in byte order order with an
// unsigned long and a pt_regs struct whose only member, sp, sits at byte
// offset spOff.
func writeRegsBTF(t *testing.T, path string, order binary.ByteOrder, spOff uint32) {
	t.Helper()

	b := newTestBTF()
	ulong := b.sized("unsigned long", btf.KindInt, 8)
	sp := uint32(len(b.strs))
	b.strs = append(append(b.strs, "sp"...), 0)
	b.add("pt_regs", btf.Type{
		Kind:       btf.KindStruct,
		Vlen:       1,
		SizeOrType: spOff + 8,
		Members:    []btf.Member{{NameOff: sp, Type: ulong, Offset: spOff * 8}},
	})
	spec, err := btf.NewSpec(order, b.types, b.strs)
	if err != nil {
		t.Fatalf("NewSpec: %v", err)
	}
	if err := os.WriteFile(path, spec.Raw(), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// TestBtfCustomPathErrors replays the oracle's custom path cases: the open
// fails with ENAMETOOLONG for a path of PATH_MAX bytes, and otherwise keeps
// the path for the load, which fails with btf__parse's errno when the
// object has CO-RE relocations and the file is missing, empty, a
// directory, not ELF or an ELF object without .BTF, or names a file whose
// name is too long. An object without CO-RE relocations never reads the
// path. Without privileges the load of that object stops at its first
// syscall instead of succeeding, past the point where a bad path fails.
func TestBtfCustomPathErrors(t *testing.T) {
	for _, want := range loadBtfCustomFixture(t).Cases {
		t.Run(want.Name, func(t *testing.T) {
			path, ok := btfCustomCasePaths[want.Name]
			if !ok {
				t.Fatalf("no path for case %s", want.Name)
			}
			obj, err := BpfObjectOpenFile(progsDir+"/"+want.Object, &BpfObjectOpenOpts{BtfCustomPath: &path})
			if got := int32(errnoOf(err)); got != want.OpenErrno {
				t.Fatalf("open errno %d (%v), want %d", got, err, want.OpenErrno)
			}
			if err != nil {
				return
			}
			defer BpfObjectClose(obj)

			err = BpfObjectLoad(obj)
			if want.LoadErrno != nil && *want.LoadErrno == 0 && (errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES)) {
				return
			}
			if got := int32(errnoOf(err)); want.LoadErrno == nil || got != *want.LoadErrno {
				t.Errorf("load errno %d (%v), want %v", got, err, errnoString(want.LoadErrno))
			}
		})
	}
}

// TestBtfCustomPathLoad loads btf_custom.bpf.o with core_custom_target.bpf.o
// as its custom BTF, as the oracle did, and compares the load, the programs
// and handle_regs's final instructions with libbpf's: the CO-RE relocation
// reads sp at the custom offset. The custom BTF has neither the fentry
// target nor the typed .ksyms variable, so the load proves that both still
// resolve against the running kernel's BTF, whose ids the test checks; a
// kernel BTF without the per-CPU variable, as on 5.10, leaves the weak
// variable unresolved. It needs root or CAP_BPF and kernel BTF, and skips
// otherwise.
func TestBtfCustomPathLoad(t *testing.T) {
	f := loadBtfCustomFixture(t)
	kernel := requireKernelBTF(t)
	activeID := findByNameKind(kernel, 1, "bpf_prog_active", btf.KindVar)
	targetID := kernelTypeID(t, kernel, "do_sys_openat2", btf.KindFunc)

	obj := openCustom(t, f.Object, progsDir+"/"+f.Target)
	err := BpfObjectLoad(obj)
	skipIfNotPermitted(t, err)
	if got := int32(errnoOf(err)); got != f.LoadErrno {
		t.Fatalf("load errno %d (%v), want %d", got, err, f.LoadErrno)
	}

	for _, want := range f.Programs {
		p := BpfObjectFindProgramByName(obj, want.Name)
		if p == nil {
			t.Fatalf("no program %s", want.Name)
		}
		if loaded := BpfProgramFD(p) >= 0; loaded != want.Loaded {
			t.Errorf("%s loaded %v, want %v", want.Name, loaded, want.Loaded)
		}
	}
	regs := BpfObjectFindProgramByName(obj, "handle_regs")
	if got, want := BpfProgramInsns(regs), f.fixtureInsns(t, "handle_regs"); !bytes.Equal(got, want) {
		t.Errorf("handle_regs instructions\n got %x\nwant %x", got, want)
	}
	if id := BpfObjectFindProgramByName(obj, "handle_fentry").attachBTFID; id != targetID {
		t.Errorf("handle_fentry attach BTF id %d, want the kernel's do_sys_openat2 %d", id, targetID)
	}
	for _, ext := range obj.externs {
		if ext.name == "bpf_prog_active" && (ext.isSet != (activeID != 0) || ext.ksym.kernelBtfID != activeID) {
			t.Errorf("bpf_prog_active resolved %v to %d, want the kernel's %d", ext.isSet, ext.ksym.kernelBtfID, activeID)
		}
	}
}

// TestBtfParseErrors checks BtfParse's errors and byte orders against
// libbpf's btf__parse: a missing file is ENOENT; a directory and a file
// shorter than the magic are EIO; a file without the magic that is not ELF
// is LIBBPF_ERRNO__FORMAT, and an ELF object without .BTF ENODATA, while
// one with an empty .BTF is EINVAL, as btf_new refuses no header, and one
// without sections or section names is LIBBPF_ERRNO__FORMAT, as
// btf_find_elf_sections refuses it, a 32-bit object as a 64-bit one; a blob
// with the magic and a truncated header is EINVAL. A raw blob in the other
// byte order parses.
func TestBtfParseErrors(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		return path
	}
	magic := binary.NativeEndian.AppendUint16(nil, btfMagic)

	for _, c := range []struct {
		name  string
		path  string
		errno syscall.Errno
	}{
		{"missing", filepath.Join(dir, "missing"), unix.ENOENT},
		{"directory", dir, unix.EIO},
		{"short", write("short", []byte{0x9f}), unix.EIO},
		{"not ELF", progsDir + "/core_custom_target.c", libbpfErrnoFormat},
		{"no .BTF", progsDir + "/usdt_target", unix.ENODATA},
		{"empty .BTF", write("empty_btf.o", synthObjectWith(t, dataSection(".BTF", []byte{}))), unix.EINVAL},
		{"no sections", write("no_sections.o", withoutSections(synthObjectWith(t))), libbpfErrnoFormat},
		{"no section names", write("no_names.o", withHeaderShstrndx(synthObjectWith(t), 0)), libbpfErrnoFormat},
		{"32-bit, no .BTF", write("no_btf32.o", elf32File(elfSection{".data", sampleBTF(t)})), unix.ENODATA},
		{"32-bit, no section names", write("no_names32.o", withHeaderShstrndx(elf32BTFFile(sampleBTF(t)), 0)), libbpfErrnoFormat},
		{"truncated header", write("truncated", append(magic, 1, 0)), unix.EINVAL},
	} {
		if _, err := BtfParse(c.path); !errors.Is(err, c.errno) {
			t.Errorf("%s: %v, want %v", c.name, err, c.errno)
		}
	}

	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		path := filepath.Join(dir, "regs-"+order.String())
		writeRegsBTF(t, path, order, 8)
		table, err := BtfParse(path)
		if err != nil {
			t.Errorf("%s blob: %v", order, err)
			continue
		}
		if regs := table.spec.Find("pt_regs", btf.KindStruct); regs == nil || len(regs.Members) != 1 || regs.Members[0].Offset != 64 {
			t.Errorf("%s blob: pt_regs %+v, want sp at bit 64", order, regs)
		}
	}
}
