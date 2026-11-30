// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"os"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	"golang.org/x/sys/unix"
)

// patchFuncLinkage reads the object at path and returns its bytes with the
// info word of its first FUNC type set to linkage 3. libbpf's parser and
// the port's accept a FUNC of any linkage, and the kernel's BTF load
// refuses one above BTF_FUNC_GLOBAL with EINVAL, so the object opens and
// its BTF load fails.
func patchFuncLinkage(t *testing.T, path string) []byte {
	t.Helper()

	data, err := os.ReadFile(path)
	mustSucceed(t, "read "+path, err)

	f, err := elf.NewFile(bytes.NewReader(data))
	mustSucceed(t, "parse "+path, err)
	sec := f.Section(".BTF")
	if sec == nil {
		t.Fatalf("%s has no .BTF section", path)
	}
	btfData, err := sec.Data()
	mustSucceed(t, "read .BTF", err)
	if sec.Flags&elf.SHF_COMPRESSED != 0 || uint64(len(btfData)) != sec.Size {
		t.Fatalf(".BTF is %d bytes at size %d, flags %v; want an uncompressed section", len(btfData), sec.Size, sec.Flags)
	}

	spec, err := btf.Parse(btfData, binary.NativeEndian)
	mustSucceed(t, "parse .BTF", err)

	var funcType *btf.Type
	types := spec.AllTypes()
	for i := range types {
		if types[i].Kind == btf.KindFunc && types[i].Vlen <= 2 {
			funcType = &types[i]
			break
		}
	}
	if funcType == nil {
		t.Fatalf("%s has no FUNC type to patch", path)
	}

	record := btf.AppendType(nil, funcType, binary.NativeEndian)
	typeStart := int(spec.Header.HdrLen + spec.Header.TypeOff)
	typeEnd := typeStart + int(spec.Header.TypeLen)
	off := bytes.Index(btfData[typeStart:typeEnd], record)
	if off < 0 {
		t.Fatalf("FUNC %q not found in the type section", funcType.Name)
	}

	info := int(sec.Offset) + typeStart + off + 4
	binary.NativeEndian.PutUint32(data[info:], uint32(btf.KindFunc)<<24|3)
	return data
}

// TestObjectBTFRefusedOptional checks bpf_object__sanitize_and_load_btf's
// optional path: a kernel that refuses the object's BTF prints libbpf's
// info message and the object loads without BTF, so its program has no BTF
// id and gets no function or line records.
func TestObjectBTFRefusedOptional(t *testing.T) {
	data := patchFuncLinkage(t, progsDir+"/kprobe.bpf.o")

	var obj *BpfObject
	msgs := capturePrints(t, func() {
		var err error
		obj, err = BpfObjectOpenMem(data, nil)
		mustSucceed(t, "open the patched object", err)
		t.Cleanup(func() { BpfObjectClose(obj) })

		if err := BpfObjectPrepare(obj); err != nil {
			skipIfNotPermitted(t, err)
			t.Fatalf("prepare the patched object: %v", err)
		}
	})
	if obj.btfFD != -1 {
		t.Errorf("object BTF fd = %d after the refused load, want -1", obj.btfFD)
	}
	want := "libbpf: Error loading .BTF into kernel: -EINVAL. BTF is optional, ignoring.\n"
	if len(msgs) != 1 || msgs[0].Level != LIBBPF_INFO || msgs[0].Msg != want {
		t.Errorf("printed %v, want one info message %q", msgs, want)
	}

	if err := BpfObjectLoad(obj); err != nil {
		skipIfNotPermitted(t, err)
		t.Fatalf("load the patched object: %v", err)
	}
	prog := BpfObjectNextProgram(obj, nil)
	if prog == nil {
		t.Fatal("object has no program")
	}
	info, err := BpfProgramInfo(prog)
	mustSucceed(t, "program info", err)
	if info.BtfID != 0 {
		t.Errorf("program BTF id = %d, want 0 without BTF", info.BtfID)
	}
	if info.NrLineInfo != 0 {
		t.Errorf("line info = %d records, want none", info.NrLineInfo)
	}
}

// TestObjectBTFRefusedMandatory checks bpf_object__sanitize_and_load_btf's
// mandatory path: an object with a struct_ops section needs its BTF, and
// the prepare fails with the BTF load's errno and libbpf's message.
func TestObjectBTFRefusedMandatory(t *testing.T) {
	data := patchFuncLinkage(t, progsDir+"/struct_ops.bpf.o")

	obj, err := BpfObjectOpenMem(data, nil)
	mustSucceed(t, "open the patched struct_ops object", err)
	t.Cleanup(func() { BpfObjectClose(obj) })

	err = BpfObjectPrepare(obj)
	skipIfNotPermitted(t, err)
	if err == nil {
		t.Fatal("prepare succeeded with a BTF the kernel must refuse")
	}
	checkObjectError(t, "mandatory BTF", err, "bpf_object__sanitize_and_load_btf", unix.EINVAL, "BTF is mandatory, can't proceed.")
}
