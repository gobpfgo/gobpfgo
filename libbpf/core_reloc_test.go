// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"encoding/json"
	"math"
	"os"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	"github.com/gobpfgo/gobpfgo/internal/elf"
)

type coreRelocInsn struct {
	Code uint32 `json:"code"`
	Dst  uint32 `json:"dst"`
	Src  uint32 `json:"src"`
	Off  int32  `json:"off"`
	Imm  int32  `json:"imm"`
}

// bpfInsn returns the instruction the oracle printed.
func (i coreRelocInsn) bpfInsn() bpfInsn {
	return bpfInsn{Code: uint8(i.Code), Dst: uint8(i.Dst), Src: uint8(i.Src), Off: int16(i.Off), Imm: i.Imm}
}

type coreRelocEntry struct {
	Section           string        `json:"section"`
	InsnOff           uint32        `json:"insn_off"`
	TypeID            uint32        `json:"type_id"`
	Kind              uint32        `json:"kind"`
	Access            string        `json:"access"`
	TargetTypeID      uint32        `json:"target_type_id"`
	OrigVal           uint64        `json:"orig_val"`
	NewVal            uint64        `json:"new_val"`
	OrigSz            uint32        `json:"orig_sz"`
	NewSz             uint32        `json:"new_sz"`
	OrigTypeID        uint32        `json:"orig_type_id"`
	NewTypeID         uint32        `json:"new_type_id"`
	Validate          bool          `json:"validate"`
	Poison            bool          `json:"poison"`
	FailMemSizeAdjust bool          `json:"fail_memsz_adjust"`
	OrigInsn          coreRelocInsn `json:"orig_insn"`
	NewInsn           coreRelocInsn `json:"new_insn"`
}

type coreRelocFixture struct {
	Relos []coreRelocEntry `json:"relos"`
}

type coreReloRef struct {
	section string
	relo    btf.CoreRelo
}

func TestCoreReloc(t *testing.T) {
	localO, err := elf.Open("../testdata/progs/core.bpf.o")
	if err != nil {
		t.Fatalf("open local object: %v", err)
	}
	local, err := btf.Parse(localO.BTF, localO.ByteOrder)
	if err != nil {
		t.Fatalf("parse local BTF: %v", err)
	}
	ext, err := btf.ParseExt(localO.BTFExt, local)
	if err != nil {
		t.Fatalf("parse local BTF.ext: %v", err)
	}

	targetO, err := elf.Open("../testdata/progs/core_target.bpf.o")
	if err != nil {
		t.Fatalf("open target object: %v", err)
	}
	target, err := btf.Parse(targetO.BTF, targetO.ByteOrder)
	if err != nil {
		t.Fatalf("parse target BTF: %v", err)
	}

	data, err := os.ReadFile("../testdata/oracle/core-reloc.json")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	var want coreRelocFixture
	if err := json.Unmarshal(data, &want); err != nil {
		t.Fatalf("parse fixture: %v", err)
	}

	var relos []coreReloRef
	for _, section := range ext.CoreRelos {
		for _, relo := range section.Relos {
			relos = append(relos, coreReloRef{section.Section, relo})
		}
	}
	if len(relos) != len(want.Relos) {
		t.Fatalf("fixture has %d relocations, parsed %d", len(want.Relos), len(relos))
	}

	sections := make(map[string][]byte)
	for _, section := range localO.Sections {
		sections[section.Name] = section.Data
	}

	for i, ref := range relos {
		entry := want.Relos[i]
		relo := ref.relo

		if ref.section != entry.Section || relo.InsnOff != entry.InsnOff {
			t.Fatalf("relocation = %s/%d, want %s/%d", ref.section, relo.InsnOff, entry.Section, entry.InsnOff)
		}
		access, err := local.String(relo.AccessStrOff)
		if err != nil {
			t.Fatalf("access string: %v", err)
		}
		if access != entry.Access || uint32(relo.Kind) != entry.Kind {
			t.Fatalf("relocation %d: access/kind = %s/%d, want %s/%d", i, access, relo.Kind, entry.Access, entry.Kind)
		}

		localType, err := local.TypeByID(relo.TypeID)
		if err != nil {
			t.Fatalf("local type %d: %v", relo.TypeID, err)
		}
		targetType := target.Find(localType.Name, localType.Kind)
		if targetType == nil {
			t.Fatalf("target type %s not found", localType.Name)
		}
		if targetType.ID != entry.TargetTypeID {
			t.Fatalf("relocation %d: target type id = %d, want %d", i, targetType.ID, entry.TargetTypeID)
		}

		res, err := local.CalcCoreRelo(relo, target, targetType.ID)
		if err != nil {
			t.Fatalf("relocation %d: CalcCoreRelo: %v", i, err)
		}
		if res.OrigVal != entry.OrigVal || res.NewVal != entry.NewVal {
			t.Fatalf("relocation %d: values = %d/%d, want %d/%d", i, res.OrigVal, res.NewVal, entry.OrigVal, entry.NewVal)
		}
		if res.OrigSize != entry.OrigSz || res.NewSize != entry.NewSz {
			t.Fatalf("relocation %d: sizes = %d/%d, want %d/%d", i, res.OrigSize, res.NewSize, entry.OrigSz, entry.NewSz)
		}
		if res.OrigTypeID != entry.OrigTypeID || res.NewTypeID != entry.NewTypeID {
			t.Fatalf("relocation %d: type ids = %d/%d, want %d/%d", i, res.OrigTypeID, res.NewTypeID, entry.OrigTypeID, entry.NewTypeID)
		}
		if res.Validate != entry.Validate || res.Poison != entry.Poison || res.FailMemSizeAdjust != entry.FailMemSizeAdjust {
			t.Fatalf("relocation %d: flags = %v/%v/%v, want %v/%v/%v",
				i, res.Validate, res.Poison, res.FailMemSizeAdjust,
				entry.Validate, entry.Poison, entry.FailMemSizeAdjust)
		}

		program := sections[ref.section]
		if program == nil {
			t.Fatalf("section %s not found", ref.section)
		}
		off := int(relo.InsnOff)
		if off+bpfInsnLength > len(program) {
			t.Fatalf("relocation %d: instruction %d out of bounds", i, off)
		}
		insns := append([]byte(nil), program...)
		insn := decodeBpfInsn(insns[off:])
		wantOrig := bpfInsn{
			Code: uint8(entry.OrigInsn.Code),
			Dst:  uint8(entry.OrigInsn.Dst),
			Src:  uint8(entry.OrigInsn.Src),
			Off:  int16(entry.OrigInsn.Off),
			Imm:  entry.OrigInsn.Imm,
		}
		if insn != wantOrig {
			t.Fatalf("relocation %d: instruction = %+v, want %+v", i, insn, wantOrig)
		}
		if err := patchCoreInsn(ref.section, insns[off:], off/bpfInsnLength, i, res); err != nil {
			t.Fatalf("relocation %d: patchCoreInsn: %v", i, err)
		}
		wantNew := bpfInsn{
			Code: uint8(entry.NewInsn.Code),
			Dst:  uint8(entry.NewInsn.Dst),
			Src:  uint8(entry.NewInsn.Src),
			Off:  int16(entry.NewInsn.Off),
			Imm:  entry.NewInsn.Imm,
		}
		if got := decodeBpfInsn(insns[off:]); got != wantNew {
			t.Fatalf("relocation %d: patched instruction = %+v, want %+v", i, got, wantNew)
		}
	}
}

// TestPatchCoreInsnALUBit31 patches w0 = 0x80000000, the 32-bit mov a newer
// clang emits for the value of an unsigned 32-bit enumerator with bit 31
// set, whose local value is 0x80000000 zero-extended. As in libbpf, the
// check compares the imm with the low 32 bits of the local value, so the
// relocation applies whichever way the local value was widened, and a
// different low half still fails.
func TestPatchCoreInsnALUBit31(t *testing.T) {
	const newVal = 0x80000001
	tests := []struct {
		name string
		orig uint64
		ok   bool
	}{
		{"zero-extended local value", 0x80000000, true},
		{"sign-extended local value", 0xffffffff80000000, true},
		{"different low half", 0x80000001, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := make([]byte, bpfInsnLength)
			encodeBpfInsn(b, bpfInsn{Code: bpfALU | bpfMOV | bpfSourceK, Imm: math.MinInt32})
			res := &btf.CoreReloResult{Validate: true, OrigVal: tt.orig, NewVal: newVal}
			err := patchCoreInsn("handle_enumval", b, 0, 0, res)
			if (err == nil) != tt.ok {
				t.Fatalf("patchCoreInsn = %v, want success %v", err, tt.ok)
			}
			if got := uint32(decodeBpfInsn(b).Imm); tt.ok && got != newVal {
				t.Errorf("patched imm %#x, want %#x", got, uint32(newVal))
			}
		})
	}
}

// TestPatchCoreInsnALUOutOfRange patches an ALU or ALU64 instruction whose new
// value does not fit in the imm field: a 32-bit mov zero-extends it, so any bit
// above the low 32 is out of range; a 64-bit add sign-extends it, so a value
// outside int32 is. As in libbpf, such a relocation warns with the value and
// poisons the instruction instead of patching it. The fits cases show that an
// ALU imm keeps its full 32 bits when written back: 0xffffffff survives as -1.
func TestPatchCoreInsnALUOutOfRange(t *testing.T) {
	tests := []struct {
		name   string
		code   uint8
		newVal int64
		poison bool
	}{
		{"32-bit mov, value over 32 bits", bpfALU | bpfMOV | bpfSourceK, int64(0x100000005), true},
		{"32-bit add, low half fits", bpfALU | bpfADD | bpfSourceK, math.MaxUint32, false},
		{"64-bit add, value over int32", bpfALU64 | bpfADD | bpfSourceK, -1<<31 - 1, true},
		{"64-bit mov, negative fits", bpfMovImm, math.MinInt32, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := make([]byte, bpfInsnLength)
			encodeBpfInsn(b, bpfInsn{Code: tt.code})
			res := &btf.CoreReloResult{NewVal: uint64(tt.newVal)}
			if err := patchCoreInsn("handle_range", b, 0, 1, res); err != nil {
				t.Fatalf("patchCoreInsn: %v", err)
			}

			got := decodeBpfInsn(b)
			if tt.poison {
				want := bpfInsn{Code: bpfJMP | bpfCall, Imm: bpfPoisonImm}
				if got != want {
					t.Errorf("patched instruction %+v, want the poison call %+v", got, want)
				}

				return
			}

			want := tt.code
			if got.Code != want || uint32(got.Imm) != uint32(tt.newVal) {
				t.Errorf("patched insn code %#x imm %d, want code %#x imm %d", got.Code, got.Imm, want, tt.newVal)
			}
		})
	}
}
