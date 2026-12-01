// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"reflect"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// The tests in this file check the .BTF.ext edges libbpf's
// bpf_object__init_btf and btf_ext__new take and the port refused until
// they were closed: a section block whose name is empty or past the string
// table, and a .BTF.ext in the other byte order than the host's. Each
// input's open, messages and prepare errno are the ones a scratch harness
// linked against the pinned libbpf gave for the same bytes, as root on
// 6.18. Like capturePrints, the tests replace the process-wide print
// function and must not run in parallel.

// extCoreReloOff is the offset of the CO-RE relocation offset in the
// .BTF.ext header, relative to the end of the header like the function and
// line info offsets.
const extCoreReloOff = 24

// extFirstSecName returns the position, in the little-endian .BTF.ext
// section ext, of the name offset of the first section block of the
// subsection whose header field is at field: past the header, the
// subsection's offset and its 4-byte record size.
func extFirstSecName(ext []byte, field int) int {
	le := binary.LittleEndian
	return int(le.Uint32(ext[extHdrLen:])+le.Uint32(ext[field:])) + 4
}

// swapExtOrder rewrites the little-endian .BTF.ext section ext in big-endian
// order: the magic and every 32-bit word after the version and flags bytes.
// clang writes every record at its minimum size, which is 32-bit words only,
// so the whole section past its first 4 bytes is 32-bit words.
func swapExtOrder(ext []byte) {
	binary.BigEndian.PutUint16(ext, binary.LittleEndian.Uint16(ext))
	for i := 4; i+4 <= len(ext); i += 4 {
		binary.BigEndian.PutUint32(ext[i:], binary.LittleEndian.Uint32(ext[i:]))
	}
}

// extSecNames are the name offsets the section name tests give the first
// section block: the empty string, and an offset past every test object's
// string table, which libbpf's btf__name_by_offset reports as NULL.
var extSecNames = []struct {
	name string
	off  uint32
}{
	{"empty", 0},
	{"past the strings", 0xffffff00},
}

// withExtSecName returns a copy of the ELF image data whose .BTF.ext has
// the first section block of the subsection at field named by off.
func withExtSecName(t *testing.T, data []byte, field int, off uint32) []byte {
	t.Helper()
	return withSectionPatch(t, data, ".BTF.ext", func(ext []byte) {
		binary.LittleEndian.PutUint32(ext[extFirstSecName(ext, field):], off)
	})
}

// TestOpenBTFExtFuncLineSectionName opens kprobe.bpf.o with its first
// function or line info section block named by the empty string or by an
// offset past the strings. libbpf's open keeps the .BTF.ext and maps the
// block to no ELF section, so the open prints nothing, and the relocation
// finds no record of that kind for handle_open and warns that it skips
// them, as libbpf's prepare does. As root the whole prepare succeeds with
// that one warning, as libbpf's did.
func TestOpenBTFExtFuncLineSectionName(t *testing.T) {
	kprobe := readProg(t, "kprobe.bpf.o")
	for _, kind := range []struct {
		name  string
		field int
		warn  string
	}{
		{"function info", extFuncInfoOff, "prog 'handle_open': missing .BTF.ext function info for the main program, skipping all of .BTF.ext func info.\n"},
		{"line info", extLineInfoOff, "prog 'handle_open': missing .BTF.ext line info for the main program, skipping all of .BTF.ext line info.\n"},
	} {
		for _, name := range extSecNames {
			t.Run(kind.name+" "+name.name, func(t *testing.T) {
				data := withExtSecName(t, kprobe, kind.field, name.off)
				obj, msgs, err := openWithPrints(t, data)
				mustSucceed(t, "open", err)
				checkPrints(t, msgs, nil)
				if len(obj.elf.BTFExt) == 0 {
					t.Fatal("the open dropped the .BTF.ext")
				}

				ext := objectExt(t, obj)
				msgs = capturePrints(t, func() { _, err = relocateWithoutKernel(t, obj, ext) })
				mustSucceed(t, "relocate", err)
				checkPrints(t, msgs, []printedMsg{warnMsg(kind.warn)})

				if os.Geteuid() != 0 {
					return
				}
				prepared, _, err := openWithPrints(t, data)
				mustSucceed(t, "open", err)
				msgs = capturePrints(t, func() { err = BpfObjectPrepare(prepared) })
				mustSucceed(t, "prepare", err)
				checkPrints(t, msgs, []printedMsg{warnMsg(kind.warn)})
			})
		}
	}
}

// TestOpenBTFExtCoreSectionName opens core_kernel.bpf.o with its first CO-RE
// section block named by the empty string or by an offset past the
// strings. The open keeps the .BTF.ext and prints nothing, as libbpf's does,
// and the CO-RE relocation fails with EINVAL, as libbpf's
// bpf_object__relocate_core refuses a section without a name before it
// reads the records. The object's own BTF stands in for the kernel's, which
// the relocation never reaches; as root the prepare, which reads the
// kernel's, fails the same way, as libbpf's did.
func TestOpenBTFExtCoreSectionName(t *testing.T) {
	core := readProg(t, "core_kernel.bpf.o")
	for _, name := range extSecNames {
		t.Run(name.name, func(t *testing.T) {
			data := withExtSecName(t, core, extCoreReloOff, name.off)
			obj, msgs, err := openWithPrints(t, data)
			mustSucceed(t, "open", err)
			checkPrints(t, msgs, nil)

			_, err = relocateWithTargets(t, obj, objectExt(t, obj), []*btf.Spec{obj.btf}, argCtxTagSupported)
			checkCoreSectionNameError(t, err)

			if os.Geteuid() != 0 {
				return
			}
			prepared, _, err := openWithPrints(t, data)
			mustSucceed(t, "open", err)
			msgs = capturePrints(t, func() { err = BpfObjectPrepare(prepared) })
			checkCoreSectionNameError(t, err)
			checkPrints(t, msgs, nil)
		})
	}
}

// checkCoreSectionNameError requires err to be the CO-RE relocation's
// EINVAL for a section without a name.
func checkCoreSectionNameError(t *testing.T, err error) {
	t.Helper()

	var e *Error
	if !errors.As(err, &e) || e.Op != "bpf_object__relocate_core" || e.Errno != unix.EINVAL {
		t.Errorf("relocation error = %v, want bpf_object__relocate_core with EINVAL", err)
	}
}

// TestOpenBTFExtOtherByteOrder opens kprobe.bpf.o, which needs its BTF for
// its .maps section, and core_kernel.bpf.o with their .BTF.ext in
// big-endian order. libbpf's btf_ext__new reads either order, so both open
// with no message and keep the .BTF.ext, whose records decode to those of
// the original.
func TestOpenBTFExtOtherByteOrder(t *testing.T) {
	for _, name := range []string{"kprobe.bpf.o", "core_kernel.bpf.o"} {
		t.Run(name, func(t *testing.T) {
			orig := readProg(t, name)
			swapped := withSectionPatch(t, orig, ".BTF.ext", swapExtOrder)
			obj, msgs, err := openWithPrints(t, swapped)
			mustSucceed(t, "open", err)
			checkPrints(t, msgs, nil)
			want, _, err := openWithPrints(t, orig)
			mustSucceed(t, "open the original", err)
			if got, want := objectExt(t, obj), objectExt(t, want); !reflect.DeepEqual(got, want) {
				t.Errorf("records of the swapped .BTF.ext = %+v, want %+v", got, want)
			}
		})
	}

}

// TestLoadBTFExtOtherByteOrder loads kprobe.bpf.o with its .BTF.ext in
// big-endian order, whose program the kernel takes with as many line
// records as the original's, and prepares core_kernel.bpf.o so, whose
// programs relocate to the original's final instructions, as libbpf's
// prepare of both succeeded. It needs root.
func TestLoadBTFExtOtherByteOrder(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("loading the objects needs root")
	}
	t.Run("kprobe.bpf.o load", func(t *testing.T) {
		orig := readProg(t, "kprobe.bpf.o")
		got := loadedLineInfo(t, withSectionPatch(t, orig, ".BTF.ext", swapExtOrder), "handle_open")
		want := loadedLineInfo(t, orig, "handle_open")
		if got != want || got == 0 {
			t.Errorf("line records of the loaded program = %d, want %d of the original, not 0", got, want)
		}
	})
	t.Run("core_kernel.bpf.o prepare", func(t *testing.T) {
		orig := readProg(t, "core_kernel.bpf.o")
		got := preparedInsns(t, withSectionPatch(t, orig, ".BTF.ext", swapExtOrder))
		want := preparedInsns(t, orig)
		if !reflect.DeepEqual(got, want) {
			t.Error("the swapped .BTF.ext relocated the programs differently from the original")
		}
	})
}

// loadedLineInfo opens and loads the object data and returns the number of
// line records the kernel holds for its program prog.
func loadedLineInfo(t *testing.T, data []byte, prog string) uint32 {
	t.Helper()

	obj, err := BpfObjectOpenMem(data, nil)
	mustSucceed(t, "open", err)
	defer BpfObjectClose(obj)
	mustSucceed(t, "load", BpfObjectLoad(obj))
	info, err := sys.ProgInfoByFD(BpfProgramFD(BpfObjectFindProgramByName(obj, prog)))
	mustSucceed(t, "program info", err)
	return info.NrLineInfo
}

// preparedInsns opens and prepares the object data and returns the final
// instructions of each of its programs, by name.
func preparedInsns(t *testing.T, data []byte) map[string][]byte {
	t.Helper()

	obj, err := BpfObjectOpenMem(data, nil)
	mustSucceed(t, "open", err)
	defer BpfObjectClose(obj)
	mustSucceed(t, "prepare", BpfObjectPrepare(obj))
	insns := make(map[string][]byte)
	for _, p := range obj.programs {
		insns[p.name] = bytes.Clone(BpfProgramInsns(p))
	}
	return insns
}
