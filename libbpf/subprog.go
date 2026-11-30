// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: bpf_object__add_programs, bpf_object__init_prog, bpf_object_init_progs, cmp_progs, prog_is_subprog, sym_is_subprog, prog_contains_insn, find_prog_by_sec_insn, bpf_object__collect_prog_relos

package libbpf

import (
	"cmp"
	"debug/elf"
	"fmt"
	"slices"
	"strings"

	objelf "github.com/gobpfgo/gobpfgo/internal/elf"
	"golang.org/x/sys/unix"
)

// textSec is the section of the subprograms: the functions that are not
// programs of their own and that programs call.
const textSec = ".text"

// parsePrograms creates the programs of the executable sections, one per
// function symbol, sorted by section index and then by offset in the
// section. Every function in .text is a subprogram. A section name that
// starts with '?' or '!' loses that byte, and its programs start DISABLED or
// MANUAL; see progSectionOf. The programs have no type yet, which initProgs
// gives them, and no relocations, which collectProgramRelos gives them. It
// also returns the index of the .text section, or 0 when the object has
// none.
func parsePrograms(e *objelf.Object) ([]*BpfProgram, int, error) {
	var programs []*BpfProgram
	textShndx := 0

	for _, sec := range e.Programs {
		if sec.Name == textSec {
			textShndx = sec.SectionIndex
		}
		progs, err := addPrograms(e, sec, textShndx, progSectionOf(sec.Name))
		if err != nil {
			return nil, 0, err
		}
		programs = append(programs, progs...)
	}

	slices.SortFunc(programs, cmpProgs)
	return programs, textShndx, nil
}

// collectProgramRelos gives each of programs, the programs parsePrograms
// created from e, the relocations of its own instructions, section by
// section. The open collects them after initProgs, as libbpf collects its
// relocations after bpf_object_init_progs.
func collectProgramRelos(e *objelf.Object, programs []*BpfProgram) error {
	for _, sec := range e.Programs {
		if err := collectProgRelos(e, programs, sec); err != nil {
			return err
		}
	}
	return nil
}

// progSection is what a program's ELF section name gives it at open: the
// name without its prefix and the load strategy of that prefix.
type progSection struct {
	name     string
	strategy BpfProgLoadStrategy
}

// progSectionOf strips the '?' or '!' that may start the ELF section name
// elfName. '?' gives the programs of the section the DISABLED load
// strategy and '!' the MANUAL one; without a prefix they are AUTO. Only the
// first byte is a prefix, so "??xdp" is the section "?xdp".
func progSectionOf(elfName string) progSection {
	s := progSection{name: elfName, strategy: BPF_PROG_LOAD_STRATEGY_AUTO}
	if rest, ok := strings.CutPrefix(elfName, "?"); ok {
		s.name, s.strategy = rest, BPF_PROG_LOAD_STRATEGY_DISABLED
	} else if rest, ok := strings.CutPrefix(elfName, "!"); ok {
		s.name, s.strategy = rest, BPF_PROG_LOAD_STRATEGY_MANUAL
	}
	return s
}

// initProgs gives each program of obj that is not a subprogram, in program
// order, what the definition of its section gives it at open, as
// findProgSecDef finds it: the type, expected attach type, flags and
// attach target of a SEC table entry, as setSecDef describes, or the type
// and expected attach type of a custom handler, which the program keeps.
// A program no definition matches keeps the zero program type,
// BPF_PROG_TYPE_UNSPEC, and fails the load unless it is disabled or
// retyped. A MANUAL struct_ops program is refused with EINVAL; otherwise a
// custom handler's ProgSetupFn runs on the program, and its error fails the
// open. The definitions are looked up program by program, so a ProgSetupFn
// that registers or unregisters a handler changes what the programs after
// it match.
func initProgs(obj *BpfObject) error {
	for _, p := range obj.programs {
		if progIsSubprog(obj, p) {
			continue
		}
		def, h := findProgSecDef(p.sectionName)
		switch {
		case def != nil:
			setSecDef(p, def)
		case h != nil:
			p.handler = h
			p.progType, p.expectedAttachType = h.progType, h.attachType
		default:
			continue
		}
		if err := checkManualStructOps(p); err != nil {
			return err
		}
		if h != nil {
			if err := setupProg(p, h); err != nil {
				return err
			}
		}
	}
	return nil
}

// setSecDef gives p the SEC table entry def: its type, expected attach
// type and flags, whether it loads for uprobe multi links when it is a
// USDT program, and for an entry whose section names a kernel BTF function
// or a function of another program, the text after the entry's name as
// the attach target.
func setSecDef(p *BpfProgram, def *secDef) {
	p.secDef = def
	p.progType = def.progType
	p.expectedAttachType = def.attachType
	p.progFlags = def.progFlags
	p.usdt = def.flags&secUSDT != 0
	if def.flags&(secAttachBTF|secAttachProg) != 0 {
		p.attachBTF = def.flags&secAttachBTF != 0
		p.attachProg = def.flags&secAttachProg != 0
		p.attachTarget, _ = def.target(p.sectionName)
	}
}

// checkManualStructOps refuses a MANUAL struct_ops program with EINVAL: the
// programs of a struct_ops map load and unload together, so none of them
// can be loaded on its own.
func checkManualStructOps(p *BpfProgram) error {
	if p.progType != BPF_PROG_TYPE_STRUCT_OPS || p.loadStrategy != BPF_PROG_LOAD_STRATEGY_MANUAL {
		return nil
	}
	return &Error{
		Op:    "bpf_object__open",
		Errno: unix.EINVAL,
		Log:   fmt.Sprintf("prog '%s': struct_ops programs do not support manual loading", p.name),
	}
}

// addPrograms creates one program for each function symbol of the executable
// section sec, in symbol table order, with what its section s gives it.
// Outside .text a static function is rejected with ENOTSUP, because a
// program must be a global function.
func addPrograms(e *objelf.Object, sec objelf.Program, textShndx int, s progSection) ([]*BpfProgram, error) {
	var programs []*BpfProgram
	for _, sym := range e.Symbols {
		if int(sym.SectionIndex) != sec.SectionIndex || sym.Type != elf.STT_FUNC {
			continue
		}

		off, size := sym.Value, sym.Size
		if off+size > uint64(len(sec.Insns)) || off+size < off {
			return nil, fmt.Errorf("sec '%s': program at offset %d crosses section boundary", sec.Name, off)
		}
		if sec.SectionIndex != textShndx && sym.Bind == elf.STB_LOCAL {
			return nil, &Error{
				Op:    "bpf_object__open",
				Errno: unix.ENOTSUP,
				Log:   fmt.Sprintf("sec '%s': program '%s' is static and not supported", sec.Name, sym.Name),
			}
		}
		if size == 0 || size%bpfInsnSize != 0 || off%bpfInsnSize != 0 {
			return nil, fmt.Errorf("sec '%s': corrupted program '%s', offset %d, size %d", sec.Name, sym.Name, off, size)
		}

		programs = append(programs, newProgram(sec, sym, s))
	}
	return programs, nil
}

// newProgram builds the program for the function sym of section sec with
// the section name and load strategy of s and autoattach on. It has the
// zero program type until initProgs gives it its section's. A global or
// weak function with hidden or internal visibility is marked so the load
// gives its BTF FUNC static linkage if it is a subprogram.
func newProgram(sec objelf.Program, sym objelf.Symbol, s progSection) *BpfProgram {
	end := sym.Value + sym.Size
	global := sym.Bind != elf.STB_LOCAL
	vis := elf.ST_VISIBILITY(sym.Other)
	return &BpfProgram{
		name:           sym.Name,
		sectionName:    s.name,
		loadStrategy:   s.strategy,
		secIdx:         sec.SectionIndex,
		secInsnOff:     int(sym.Value / bpfInsnSize),
		secInsnCnt:     int(sym.Size / bpfInsnSize),
		symGlobal:      global,
		markBtfStatic:  global && (vis == elf.STV_HIDDEN || vis == elf.STV_INTERNAL),
		exceptionCbIdx: -1,
		insns:          sec.Insns[sym.Value:end:end],
		fd:             -1,
		autoattach:     true,
	}
}

// cmpProgs orders programs by section index and then by first instruction,
// the order findProgBySecInsn searches.
func cmpProgs(a, b *BpfProgram) int {
	if a.secIdx != b.secIdx {
		return cmp.Compare(a.secIdx, b.secIdx)
	}
	return cmp.Compare(a.secInsnOff, b.secInsnOff)
}

// collectProgRelos gives each program of section sec the relocations of its
// own instructions, with offsets from the program's first instruction. A
// relocation outside every program, such as one in a weak function another
// object overrode, is dropped.
func collectProgRelos(e *objelf.Object, programs []*BpfProgram, sec objelf.Program) error {
	for i, rel := range sec.Relocs {
		if int(rel.SymbolIndex) >= len(e.Symbols) {
			return fmt.Errorf("sec '%s': symbol #%d not found for relo #%d", sec.Name, rel.SymbolIndex, i)
		}
		sym := e.Symbols[rel.SymbolIndex]
		if int(sym.SectionIndex) >= len(e.Sections) {
			return fmt.Errorf("sec '%s': corrupted symbol #%d pointing to invalid section #%d for relo #%d",
				sec.Name, rel.SymbolIndex, sym.SectionIndex, i)
		}
		if rel.Offset%bpfInsnSize != 0 || rel.Offset >= uint64(len(sec.Insns)) {
			return fmt.Errorf("sec '%s': invalid offset 0x%x for relo #%d", sec.Name, rel.Offset, i)
		}

		prog := findProgBySecInsn(programs, sec.SectionIndex, int(rel.Offset/bpfInsnSize))
		if prog == nil {
			continue
		}
		rel.Offset -= uint64(prog.secInsnOff * bpfInsnSize)
		prog.relocs = append(prog.relocs, rel)
	}
	return nil
}

// findProgBySecInsn returns the program of section secIdx that contains
// instruction insnIdx of the section, or nil. programs must be sorted with
// cmpProgs.
func findProgBySecInsn(programs []*BpfProgram, secIdx, insnIdx int) *BpfProgram {
	if len(programs) == 0 {
		return nil
	}

	l, r := 0, len(programs)-1
	for l < r {
		m := l + (r-l+1)/2
		p := programs[m]
		if p.secIdx < secIdx || (p.secIdx == secIdx && p.secInsnOff <= insnIdx) {
			l = m
		} else {
			r = m - 1
		}
	}

	if p := programs[l]; p.secIdx == secIdx && progContainsInsn(p, insnIdx) {
		return p
	}
	return nil
}

// progContainsInsn reports whether section instruction insnIdx is inside p.
func progContainsInsn(p *BpfProgram, insnIdx int) bool {
	return insnIdx >= p.secInsnOff && insnIdx < p.secInsnOff+p.secInsnCnt
}

// progIsSubprog reports whether p is a subprogram: a function in .text that
// is only loaded as part of the programs that call it.
func progIsSubprog(obj *BpfObject, p *BpfProgram) bool {
	return p.secIdx == obj.textShndx
}

// symIsSubprog reports whether a relocation against sym refers to a .text
// function: a static one through the section symbol, or a global or weak one
// through its own symbol.
func symIsSubprog(sym objelf.Symbol, textShndx int) bool {
	if int(sym.SectionIndex) != textShndx {
		return false
	}
	if sym.Bind == elf.STB_LOCAL && sym.Type == elf.STT_SECTION {
		return true
	}
	return (sym.Bind == elf.STB_GLOBAL || sym.Bind == elf.STB_WEAK) && sym.Type == elf.STT_FUNC
}
