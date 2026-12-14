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
	"golang.org/x/sys/unix"
)

// walkObjectSections goes through the sections of e in order, as the open
// collects them, and returns the first refusal libbpf's collection makes
// there:
//
//   - a .BTF or .BTF.ext section that is not SHT_PROGBITS is
//     LIBBPF_ERRNO__FORMAT, with the section's type, index and name in the
//     log. A section of the SHT_STRTAB or SHT_LLVM_ADDRSIG type is not
//     refused, as ignoreElfSection describes. The open does not check
//     .BTF.base, which libbpf's open ignores; BtfParse does, as
//     btf_find_elf_sections does.
//   - a legacy "maps" section is EOPNOTSUPP, with libbpf's message in the
//     log.
//   - a "version" section that is not 4 bytes long is LIBBPF_ERRNO__FORMAT,
//     with "invalid kver section" in the log.
//   - a relocation section whose entries are not 16 bytes, or whose target
//     index is at or past the section count, is LIBBPF_ERRNO__FORMAT.
//     libbpf prints no message there, so the log is empty.
//
// It also prints libbpf's info message for every section the open skips
// before the walk ends, as collectSection describes.
func walkObjectSections(e *objelf.Object) error {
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
		if err := collectSection(e, sec); err != nil {
			return err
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

// collectSection prints libbpf's info message when the open skips sec, a
// section ignoreElfSection does not pass over, and returns libbpf's refusal
// of a "version" section, a legacy "maps" section or a relocation section,
// as walkObjectSections describes. The open skips a non-empty SHT_PROGBITS
// section that is neither code nor data of a name it reads, a relocation
// section of a section that is neither code nor one whose relocations it
// reads, and a section of a type it does not read.
func collectSection(e *objelf.Object, sec *objelf.Section) error {
	switch {
	case sec.Name == "license", sec.Name == mapsSec, sec.Name == ".BTF", sec.Name == ".BTF.ext":
		return nil
	case sec.Name == "version":
		if len(sec.Data) != 4 {
			return kverError()
		}
		return nil
	case sec.Name == "maps":
		return &Error{
			Op:    "bpf_object__open",
			Errno: unix.EOPNOTSUPP,
			Log:   "elf: legacy map definitions in 'maps' section are not supported by libbpf v1.0+",
		}
	case sec.Type == elf.SHT_SYMTAB:
		return nil
	case sec.Type == elf.SHT_PROGBITS && len(sec.Data) > 0:
		if sec.Flags&elf.SHF_EXECINSTR == 0 && !isCollectedDataSection(sec.Name) {
			prInfo("elf: skipping unrecognized data section(%d) %s\n", sec.Index, sec.Name)
		}
		return nil
	case sec.Type == elf.SHT_REL:
		return collectRelSection(e, sec)
	case sec.Type == elf.SHT_NOBITS && secNameIs(sec.Name, bssSec):
		return nil
	default:
		prInfo("elf: skipping section(%d) %s (size %d)\n", sec.Index, sec.Name, sec.Size)
		return nil
	}
}

// kverError is the open's refusal of a "version" section that is not 4
// bytes long.
func kverError() error {
	return &Error{Op: "bpf_object__open", Errno: libbpfErrnoFormat, Log: "invalid kver section"}
}

// collectRelSection is collectSection for the relocation section sec: it
// refuses sec with LIBBPF_ERRNO__FORMAT when its entries are not 16 bytes or
// its target, the section index in sh_info, is at or past the section
// count, and prints the skip otherwise. libbpf reads sh_info into an int but
// compares it with the unsigned section count, so an index past 2^31 is
// refused too.
func collectRelSection(e *objelf.Object, sec *objelf.Section) error {
	if sec.Entsize != elfRelSize || int(sec.Info) >= len(e.Sections) {
		return &Error{Op: "bpf_object__open", Errno: libbpfErrnoFormat}
	}
	target := &e.Sections[sec.Info]
	if target.Flags&elf.SHF_EXECINSTR == 0 && !isCollectedRelSection(sec.Name) {
		prInfo("elf: skipping relo section(%d) %s for section(%d) %s\n", sec.Index, sec.Name, sec.Info, target.Name)
	}
	return nil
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
// hold function pointers, struct_ops variables and .maps, and the arena,
// whose variables may hold pointers.
func isCollectedRelSection(name string) bool {
	switch name {
	case ".rel" + arenaSec, ".rel" + structOpsSec, ".rel" + structOpsLinkSec, ".rel?" + structOpsSec, ".rel?" + structOpsLinkSec, ".rel" + mapsSec:
		return true
	}
	return secNameIs(name, ".rel"+rodataSec) || secNameIs(name, ".rel"+dataRelRoSec)
}
