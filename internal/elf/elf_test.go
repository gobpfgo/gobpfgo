// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

package elf

import (
	"bytes"
	"debug/elf"
	"fmt"
	"testing"
)

// TestOpenBTFBase reads the .BTF.base section, the distilled base BTF next
// to a split .BTF, into BTFBase: nil without the section, its bytes with
// it, and empty but not nil when it is empty.
func TestOpenBTFBase(t *testing.T) {
	open := func(sections ...OutputSection) *Object {
		t.Helper()
		out := Output{Sections: append(sections, OutputSection{Name: ".strtab", Type: elf.SHT_STRTAB, Addralign: 1})}
		data, err := Marshal(&out)
		if err != nil {
			t.Fatalf("Marshal: %v", err)
		}
		o, err := OpenBytes(data)
		if err != nil {
			t.Fatalf("OpenBytes: %v", err)
		}
		return o
	}
	btf := OutputSection{Name: ".BTF", Type: elf.SHT_PROGBITS, Addralign: 4, Data: []byte{1, 2, 3, 4}}

	if o := open(btf); o.BTFBase != nil || !bytes.Equal(o.BTF, btf.Data) {
		t.Errorf("without .BTF.base: BTFBase %x, BTF %x", o.BTFBase, o.BTF)
	}
	base := OutputSection{Name: ".BTF.base", Type: elf.SHT_PROGBITS, Addralign: 4, Data: []byte{5, 6, 7, 8, 9, 10, 11, 12}}
	if o := open(base, btf); !bytes.Equal(o.BTFBase, base.Data) || !bytes.Equal(o.BTF, btf.Data) {
		t.Errorf("with .BTF.base: BTFBase %x, BTF %x", o.BTFBase, o.BTF)
	}
	base.Data = nil
	if o := open(btf, base); o.BTFBase == nil || len(o.BTFBase) != 0 {
		t.Errorf("with an empty .BTF.base: BTFBase %#v, want empty but not nil", o.BTFBase)
	}
}

// setSectionType sets the section header type of the first section named
// name in the 64-bit ELF image data to typ, in place, and returns the
// section's index.
func setSectionType(t *testing.T, data []byte, name string, typ elf.SectionType) int {
	t.Helper()

	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("parse ELF: %v", err)
	}
	for i, s := range f.Sections {
		if s.Name == name {
			shoff := f.ByteOrder.Uint64(data[0x28:])
			shentsize := uint64(f.ByteOrder.Uint16(data[0x3a:]))
			f.ByteOrder.PutUint32(data[shoff+uint64(i)*shentsize+4:], uint32(typ))
			return i
		}
	}
	t.Fatalf("no %s section", name)
	return 0
}

// TestOpenBTFSectionType checks BTFSectionErr: nil when .BTF, .BTF.ext and
// .BTF.base are SHT_PROGBITS, and otherwise libbpf's message for the first
// of them in section order that is not, whose bytes the reader keeps when
// the type has any. Another section of a type other than SHT_PROGBITS does
// not count.
func TestOpenBTFSectionType(t *testing.T) {
	out := Output{Sections: []OutputSection{
		{Name: ".BTF.base", Type: elf.SHT_PROGBITS, Addralign: 4, Data: []byte{5, 6, 7, 8}},
		{Name: ".BTF", Type: elf.SHT_PROGBITS, Addralign: 4, Data: []byte{1, 2, 3, 4}},
		{Name: ".BTF.ext", Type: elf.SHT_PROGBITS, Addralign: 4, Data: []byte{9, 10, 11, 12}},
		{Name: ".bss", Type: elf.SHT_NOBITS, Flags: elf.SHF_WRITE | elf.SHF_ALLOC, Addralign: 8, Size: 8},
		{Name: ".strtab", Type: elf.SHT_STRTAB, Addralign: 1},
	}}
	clean, err := Marshal(&out)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	open := func(data []byte) *Object {
		t.Helper()
		o, err := OpenBytes(data)
		if err != nil {
			t.Fatalf("OpenBytes: %v", err)
		}
		return o
	}
	if o := open(clean); o.BTFSectionErr != nil {
		t.Fatalf("BTFSectionErr = %v, want nil", o.BTFSectionErr)
	}

	data := bytes.Clone(clean)
	idx := setSectionType(t, data, ".BTF", elf.SHT_NULL)
	o := open(data)
	want := fmt.Sprintf("unexpected section type (0) of section(%d, .BTF)", idx)
	if o.BTFSectionErr == nil || o.BTFSectionErr.Error() != want {
		t.Errorf("BTFSectionErr = %v, want %q", o.BTFSectionErr, want)
	}
	if !bytes.Equal(o.BTF, []byte{1, 2, 3, 4}) {
		t.Errorf("BTF = %x, want the section's bytes", o.BTF)
	}

	data = bytes.Clone(clean)
	setSectionType(t, data, ".BTF.ext", elf.SHT_NOBITS)
	idx = setSectionType(t, data, ".BTF.base", elf.SHT_NOTE)
	o = open(data)
	want = fmt.Sprintf("unexpected section type (%d) of section(%d, .BTF.base)", uint32(elf.SHT_NOTE), idx)
	if o.BTFSectionErr == nil || o.BTFSectionErr.Error() != want {
		t.Errorf("BTFSectionErr = %v, want %q", o.BTFSectionErr, want)
	}
	if o.BTFExt != nil || !bytes.Equal(o.BTFBase, []byte{5, 6, 7, 8}) {
		t.Errorf("BTFExt = %x, BTFBase = %x; want none for SHT_NOBITS and the bytes of SHT_NOTE", o.BTFExt, o.BTFBase)
	}
}

func TestOpenKprobe(t *testing.T) {
	o, err := Open("../../testdata/progs/kprobe.bpf.o")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	if o.Machine != elf.EM_BPF {
		t.Fatalf("machine = %v, want EM_BPF", o.Machine)
	}
	if o.License != "GPL" {
		t.Fatalf("license = %q, want GPL", o.License)
	}
	if len(o.Maps) == 0 {
		t.Fatal(".maps is empty")
	}
	if len(o.BTF) == 0 {
		t.Fatal(".BTF is empty")
	}
	if len(o.BTFExt) == 0 {
		t.Fatal(".BTF.ext is empty")
	}

	var prog *Program
	for i := range o.Programs {
		if o.Programs[i].Name == "kprobe/do_sys_openat2" {
			prog = &o.Programs[i]
			break
		}
	}
	if prog == nil {
		t.Fatalf("program section not found in %v", programNames(o.Programs))
	}
	if len(prog.Insns) == 0 || len(prog.Insns)%8 != 0 {
		t.Fatalf("instruction bytes = %d, want a non-zero multiple of 8", len(prog.Insns))
	}

	var handle *Symbol
	for i := range o.Symbols {
		if o.Symbols[i].Name == "handle_open" && o.Symbols[i].Type == elf.STT_FUNC {
			handle = &o.Symbols[i]
			break
		}
	}
	if handle == nil {
		t.Fatal("handle_open FUNC symbol not found")
	}
	if handle.Section != "kprobe/do_sys_openat2" {
		t.Fatalf("handle_open section = %q", handle.Section)
	}

	var mapReloc *Reloc
	for i := range o.Relocations {
		if o.Relocations[i].Symbol == "counts" && o.Relocations[i].Type == R_BPF_64_64 {
			mapReloc = &o.Relocations[i]
			break
		}
	}
	if mapReloc == nil {
		t.Fatal("counts R_BPF_64_64 relocation not found")
	}
	if mapReloc.Section != "kprobe/do_sys_openat2" {
		t.Fatalf("relocation target = %q", mapReloc.Section)
	}
	if len(prog.Relocs) == 0 {
		t.Fatal("program has no relocations")
	}
}

func programNames(programs []Program) []string {
	names := make([]string, len(programs))
	for i := range programs {
		names[i] = programs[i].Name
	}
	return names
}
