// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original Go ELF reader
// libbpf-source: src/btf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: btf_find_elf_sections, btf_parse_elf

package elf

import (
	"debug/elf"
	"encoding/binary"
	"fmt"
	"io"
)

// BTFFile is the part of a 64-bit ELF file that a BTF file parse reads: the
// header's class and byte order, the section count, the null section
// included, each section's size by name, a later section of a name winning,
// and the bytes of the .BTF and .BTF.base sections, nil when the file has
// no such section and empty but not nil for an empty one, the last of each
// name. BTFSectionErr is set as Object's is.
type BTFFile struct {
	Class         elf.Class
	ByteOrder     binary.ByteOrder
	SectionCount  int
	SectionSizes  map[string]uint64
	BTF           []byte
	BTFBase       []byte
	BTFSectionErr error
}

// ReadBTF reads the BTF sections of the 64-bit ELF file r, as libbpf's
// btf_find_elf_sections finds them, from the section headers and the bytes
// of the .BTF and .BTF.base sections alone: no other section's bytes, no
// symbol and no relocation are read, so a large image, such as a vmlinux
// with its debug information, costs its headers and its BTF. A file the
// header or section headers of which do not parse, a 32-bit file and a BTF
// section whose bytes cannot be read are errors.
func ReadBTF(r io.ReaderAt) (*BTFFile, error) {
	f, err := elf.NewFile(r)
	if err != nil {
		return nil, fmt.Errorf("elf: parse: %w", err)
	}
	if f.Class != elf.ELFCLASS64 {
		return nil, fmt.Errorf("elf: unsupported class %v", f.Class)
	}

	file := &BTFFile{
		Class:        f.Class,
		ByteOrder:    f.ByteOrder,
		SectionCount: len(f.Sections),
		SectionSizes: make(map[string]uint64, len(f.Sections)),
	}
	for i, s := range f.Sections {
		file.SectionSizes[s.Name] = s.Size
		if err := btfSectionTypeErr(i, s); err != nil && file.BTFSectionErr == nil {
			file.BTFSectionErr = err
		}
		if s.Type == elf.SHT_NOBITS || (s.Name != ".BTF" && s.Name != ".BTF.base") {
			continue
		}
		data, err := s.Data()
		if err != nil {
			return nil, fmt.Errorf("elf: section %s: %w", s.Name, err)
		}
		if s.Name == ".BTF" {
			file.BTF = data
		} else {
			file.BTFBase = data
		}
	}
	return file, nil
}

// btfSectionTypeErr returns libbpf's refusal of section s at index idx when
// it is named .BTF, .BTF.ext or .BTF.base and is not SHT_PROGBITS, and nil
// otherwise.
func btfSectionTypeErr(idx int, s *elf.Section) error {
	switch s.Name {
	case ".BTF", ".BTF.ext", ".BTF.base":
		if s.Type != elf.SHT_PROGBITS {
			return fmt.Errorf("unexpected section type (%d) of section(%d, %s)", uint32(s.Type), idx, s.Name)
		}
	}
	return nil
}
