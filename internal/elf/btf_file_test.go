// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

package elf

import (
	"bytes"
	"debug/elf"
	"fmt"
	"io"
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
// ELF and a 32-bit one, whose class the BTF parse does not take.
func TestReadBTFRefusesOthers(t *testing.T) {
	out := btfFileOutput()
	data, err := Marshal(&out)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	elf32 := bytes.Clone(data)
	elf32[elf.EI_CLASS] = byte(elf.ELFCLASS32)

	for name, input := range map[string][]byte{"text": []byte("not an ELF file\n"), "32-bit": elf32} {
		if _, err := ReadBTF(bytes.NewReader(input)); err == nil {
			t.Errorf("ReadBTF of %s succeeded, want an error", name)
		}
	}
}
