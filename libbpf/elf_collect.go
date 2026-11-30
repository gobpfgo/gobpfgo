// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: bpf_object__elf_collect, ignore_elf_section, is_sec_name_dwarf, section_have_execinstr

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"debug/elf"
	"fmt"
	"strings"

	objelf "github.com/gobpfgo/gobpfgo/internal/elf"
)

// walkObjectSections goes through the sections of e in order, as the open
// collects them, and refuses a .BTF or .BTF.ext section that is not
// SHT_PROGBITS with LIBBPF_ERRNO__FORMAT, the first such section in section
// order. A section of the SHT_STRTAB or SHT_LLVM_ADDRSIG type is not
// refused, as ignoreElfSection describes. The open does not check .BTF.base,
// which libbpf's open ignores; BtfParse does, as btf_find_elf_sections does.
//
// It also prints libbpf's info message for every section the open skips, as
// reportSkippedSection describes, until a section libbpf refuses there: a
// legacy "maps" section, a "version" section that is not 4 bytes long, or a
// relocation section whose entries are not 16 bytes or whose target is past
// the last section. libbpf stops at such a section, so nothing more is
// printed; the port refuses those objects later, or not at all, so the walk
// still checks the .BTF and .BTF.ext sections after it.
func walkObjectSections(e *objelf.Object) error {
	refused := false
	for i := 1; i < len(e.Sections); i++ {
		sec := &e.Sections[i]
		if ignoreElfSection(sec) {
			continue
		}
		if (sec.Name == ".BTF" || sec.Name == ".BTF.ext") && sec.Type != elf.SHT_PROGBITS {
			return &Error{
				Op:    "bpf_object__open",
				Errno: libbpfErrnoFormat,
				Log:   fmt.Sprintf("unexpected section type (%d) of section(%d, %s)", uint32(sec.Type), sec.Index, sec.Name),
			}
		}
		if !refused {
			refused = reportSkippedSection(e, sec)
		}
	}
	return nil
}

// ignoreElfSection reports whether the open passes over sec before it looks
// at its name: a string table, LLVM's address-significance table, an empty
// .text, a DWARF section, and the relocations of a DWARF section, .BTF and
// .BTF.ext.
func ignoreElfSection(sec *objelf.Section) bool {
	switch {
	case sec.Type == elf.SHT_STRTAB, sec.Type == objelf.SHT_LLVM_ADDRSIG:
		return true
	case sec.Type == elf.SHT_PROGBITS && sec.Size == 0 && sec.Name == textSec:
		return true
	case isDwarfSecName(sec.Name):
		return true
	}
	if target, ok := strings.CutPrefix(sec.Name, ".rel"); ok {
		return isDwarfSecName(target) || target == ".BTF" || target == ".BTF.ext"
	}
	return false
}

// reportSkippedSection prints libbpf's info message when the open skips sec,
// a section ignoreElfSection does not pass over, and reports whether libbpf
// refuses the object at sec instead, as walkObjectSections describes. The
// open skips a non-empty SHT_PROGBITS section that is neither code nor
// data of a name it reads, a relocation section of a section that is
// neither code nor one whose relocations it reads, and a section of a type
// it does not read.
func reportSkippedSection(e *objelf.Object, sec *objelf.Section) bool {
	switch {
	case sec.Name == "license", sec.Name == mapsSec, sec.Name == ".BTF", sec.Name == ".BTF.ext":
		return false
	case sec.Name == "version":
		return len(sec.Data) != 4
	case sec.Name == "maps":
		return true
	case sec.Type == elf.SHT_SYMTAB:
		return false
	case sec.Type == elf.SHT_PROGBITS && len(sec.Data) > 0:
		if sec.Flags&elf.SHF_EXECINSTR == 0 && !isCollectedDataSection(sec.Name) {
			prInfo("elf: skipping unrecognized data section(%d) %s\n", sec.Index, sec.Name)
		}
		return false
	case sec.Type == elf.SHT_REL:
		return reportSkippedRelSection(e, sec)
	case sec.Type == elf.SHT_NOBITS && secNameIs(sec.Name, bssSec):
		return false
	default:
		prInfo("elf: skipping section(%d) %s (size %d)\n", sec.Index, sec.Name, sec.Size)
		return false
	}
}

// reportSkippedRelSection is reportSkippedSection for the relocation section
// sec. libbpf reads sh_info, the index of the section sec relocates, into an
// int, so an index past 2^31 is negative: it passes the bound check, and the
// target is not code and has no name.
func reportSkippedRelSection(e *objelf.Object, sec *objelf.Section) bool {
	target := int(int32(sec.Info))
	if sec.Entsize != elfRelSize || target >= len(e.Sections) {
		return true
	}
	targetExec, targetName := false, "<?>"
	if target >= 0 {
		targetExec = e.Sections[target].Flags&elf.SHF_EXECINSTR != 0
		targetName = e.Sections[target].Name
	}
	if !targetExec && !isCollectedRelSection(sec.Name) {
		prInfo("elf: skipping relo section(%d) %s for section(%d) %s\n", sec.Index, sec.Name, target, targetName)
	}
	return false
}

// isCollectedDataSection reports whether the open reads the non-executable
// SHT_PROGBITS section name: global data, struct_ops variables, the arena's
// initial data or the jump tables.
func isCollectedDataSection(name string) bool {
	switch name {
	case structOpsSec, structOpsLinkSec, "?" + structOpsSec, "?" + structOpsLinkSec, arenaSec, jumptablesSec:
		return true
	}
	return secNameIs(name, dataRelRoSec) || secNameIs(name, dataSec) ||
		secNameIs(name, rodataSec) || secNameIs(name, percpuSec)
}

// isCollectedRelSection reports whether the open reads the relocation
// section name of a section that is not code: read-only data, which may
// hold function pointers, struct_ops variables and .maps.
func isCollectedRelSection(name string) bool {
	switch name {
	case ".rel" + structOpsSec, ".rel" + structOpsLinkSec, ".rel?" + structOpsSec, ".rel?" + structOpsLinkSec, ".rel" + mapsSec:
		return true
	}
	return secNameIs(name, ".rel"+rodataSec) || secNameIs(name, ".rel"+dataRelRoSec)
}
