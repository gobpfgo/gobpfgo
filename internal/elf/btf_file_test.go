// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

package elf

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"io"
	"slices"
	"testing"
)

// recordingReader is an io.ReaderAt over data that records the byte range
// of every read.
type recordingReader struct {
	data  []byte
	reads [][2]int64
}

func (r *recordingReader) ReadAt(p []byte, off int64) (int, error) {
	r.reads = append(r.reads, [2]int64{off, off + int64(len(p))})
	if off >= int64(len(r.data)) {
		return 0, io.EOF
	}
	n := copy(p, r.data[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// btfFileOutput is an object with every BTF section, a data section and a
// .bss, for the ReadBTF tests.
func btfFileOutput() Output {
	return Output{Sections: []OutputSection{
		{Name: ".BTF.base", Type: elf.SHT_PROGBITS, Addralign: 4, Data: []byte{5, 6, 7, 8}},
		{Name: ".BTF", Type: elf.SHT_PROGBITS, Addralign: 4, Data: []byte{1, 2, 3, 4}},
		{Name: ".BTF.ext", Type: elf.SHT_PROGBITS, Addralign: 4, Data: []byte{9, 10, 11, 12}},
		{Name: ".data", Type: elf.SHT_PROGBITS, Flags: elf.SHF_WRITE | elf.SHF_ALLOC, Addralign: 8, Data: bytes.Repeat([]byte{0xee}, 64)},
		{Name: ".bss", Type: elf.SHT_NOBITS, Flags: elf.SHF_WRITE | elf.SHF_ALLOC, Addralign: 8, Size: 8},
		{Name: ".strtab", Type: elf.SHT_STRTAB, Addralign: 1},
	}}
}

// TestReadBTF reads an object through a reader that records every read:
// ReadBTF returns the BTF sections, the section count and the section sizes
// OpenBytes finds, and reads no byte of a section other than .BTF,
// .BTF.base and the section names.
func TestReadBTF(t *testing.T) {
	out := btfFileOutput()
	data, err := Marshal(&out)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	want, err := OpenBytes(data)
	if err != nil {
		t.Fatalf("OpenBytes: %v", err)
	}

	r := &recordingReader{data: data}
	got, err := ReadBTF(r)
	if err != nil {
		t.Fatalf("ReadBTF: %v", err)
	}
	if !bytes.Equal(got.BTF, want.BTF) || !bytes.Equal(got.BTFBase, want.BTFBase) || got.BTFSectionErr != nil {
		t.Errorf("ReadBTF = BTF %x, base %x, %v; want %x, %x and no error", got.BTF, got.BTFBase, got.BTFSectionErr, want.BTF, want.BTFBase)
	}
	if got.SectionCount != len(want.Sections) || got.ByteOrder != want.ByteOrder {
		t.Errorf("ReadBTF = %d sections in %v, want %d in %v", got.SectionCount, got.ByteOrder, len(want.Sections), want.ByteOrder)
	}
	for _, s := range want.Sections {
		if got.SectionSizes[s.Name] != s.Size {
			t.Errorf("size of %q = %d, want %d", s.Name, got.SectionSizes[s.Name], s.Size)
		}
	}
	checkUnread(t, data, r.reads, ".BTF.ext", ".data")
}

// checkUnread requires no read of reads to touch the bytes of the sections
// names of the ELF image data.
func checkUnread(t *testing.T, data []byte, reads [][2]int64, names ...string) {
	t.Helper()

	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("parse ELF: %v", err)
	}
	for _, name := range names {
		s := f.Section(name)
		start, end := int64(s.Offset), int64(s.Offset+s.Size)
		for _, read := range reads {
			if read[0] < end && start < read[1] {
				t.Errorf("read [%d, %d) touches %s at [%d, %d)", read[0], read[1], name, start, end)
			}
		}
	}
}

// TestReadBTFSectionType checks that ReadBTF sets BTFSectionErr as
// OpenBytes does, for the first BTF section that is not SHT_PROGBITS, and
// reads no bytes for an SHT_NOBITS .BTF.
func TestReadBTFSectionType(t *testing.T) {
	out := btfFileOutput()
	data, err := Marshal(&out)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	idx := setSectionType(t, data, ".BTF", elf.SHT_NOBITS)

	got, err := ReadBTF(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("ReadBTF: %v", err)
	}
	want := fmt.Sprintf("unexpected section type (%d) of section(%d, .BTF)", uint32(elf.SHT_NOBITS), idx)
	if got.BTFSectionErr == nil || got.BTFSectionErr.Error() != want || got.BTF != nil {
		t.Errorf("ReadBTF = %v with BTF %x, want %q and no BTF", got.BTFSectionErr, got.BTF, want)
	}
}

// TestReadBTFRefusesOthers checks that ReadBTF refuses a file that is not
// ELF and one of neither class.
func TestReadBTFRefusesOthers(t *testing.T) {
	out := btfFileOutput()
	data, err := Marshal(&out)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	noClass := bytes.Clone(data)
	noClass[elf.EI_CLASS] = byte(elf.ELFCLASSNONE)

	for name, input := range map[string][]byte{"text": []byte("not an ELF file\n"), "no class": noClass} {
		if _, err := ReadBTF(bytes.NewReader(input)); err == nil {
			t.Errorf("ReadBTF of %s succeeded, want an error", name)
		}
	}
}

// TestReadBTF32 reads a 32-bit file with every BTF section, a data section
// and a .bss: ReadBTF returns its class, its BTF sections, section count
// and section sizes, and reads no byte of a section other than .BTF,
// .BTF.base and the section names, as for a 64-bit file.
func TestReadBTF32(t *testing.T) {
	data := marshal32(btfFileOutput().Sections)
	r := &recordingReader{data: data}
	got, err := ReadBTF(r)
	if err != nil {
		t.Fatalf("ReadBTF: %v", err)
	}
	// The null section, the sections and .shstrtab.
	wantCount := len(btfFileOutput().Sections) + 2
	if got.Class != elf.ELFCLASS32 || got.ByteOrder != binary.LittleEndian || got.SectionCount != wantCount {
		t.Errorf("ReadBTF = %v %v with %d sections, want ELFCLASS32 little-endian with %d", got.Class, got.ByteOrder, got.SectionCount, wantCount)
	}
	if !bytes.Equal(got.BTF, []byte{1, 2, 3, 4}) || !bytes.Equal(got.BTFBase, []byte{5, 6, 7, 8}) || got.BTFSectionErr != nil {
		t.Errorf("ReadBTF = BTF %x, base %x, %v; want 01020304, 05060708 and no error", got.BTF, got.BTFBase, got.BTFSectionErr)
	}
	for _, s := range btfFileOutput().Sections {
		size := uint64(len(s.Data)) + s.Size
		if got.SectionSizes[s.Name] != size {
			t.Errorf("size of %q = %d, want %d", s.Name, got.SectionSizes[s.Name], size)
		}
	}
	checkUnread(t, data, r.reads, ".BTF.ext", ".data")
}

// marshal32 returns a little-endian ELFCLASS32 relocatable EM_BPF file of
// sections, after the null section, with their data, or an SHT_NOBITS
// section's size, and a .shstrtab of their names last: the header, each
// section's bytes at a 4-byte boundary and the section header table. The
// Entsize, Info and Relocs of a section are not written.
func marshal32(sections []OutputSection) []byte {
	const headerSize, sectionHeaderSize, align = 52, 40, 4
	names := newStringTable()
	for _, s := range sections {
		names.add(s.Name)
	}
	names.add(shstrtabName)
	sections = append(slices.Clone(sections), OutputSection{Name: shstrtabName, Type: elf.SHT_STRTAB, Data: names.data})

	body := make([]byte, headerSize)
	headers := make([]byte, sectionHeaderSize)
	for _, s := range sections {
		off := alignUp(uint64(len(body)), align)
		body = padTo(body, off)
		body = append(body, s.Data...)
		size := uint32(len(s.Data)) + uint32(s.Size)
		for _, word := range []uint32{names.add(s.Name), uint32(s.Type), uint32(s.Flags), 0, uint32(off), size, 0, 0, align, 0} {
			headers = le.AppendUint32(headers, word)
		}
	}
	shoff := alignUp(uint64(len(body)), align)
	body = append(padTo(body, shoff), headers...)

	header := append([]byte(elf.ELFMAG), byte(elf.ELFCLASS32), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT))
	header = padTo(header, elf.EI_NIDENT)
	header = le.AppendUint16(header, uint16(elf.ET_REL))
	header = le.AppendUint16(header, uint16(elf.EM_BPF))
	header = le.AppendUint32(header, uint32(elf.EV_CURRENT))
	for _, word := range []uint32{0, 0, uint32(shoff), 0} { // e_entry, e_phoff, e_shoff, e_flags
		header = le.AppendUint32(header, word)
	}
	for _, half := range []int{headerSize, 0, 0, sectionHeaderSize, len(sections) + 1, len(sections)} { // e_ehsize to e_shstrndx
		header = le.AppendUint16(header, uint16(half))
	}
	copy(body, header)
	return body
}
