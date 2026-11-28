// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// TestXdpFragsLoad loads xdp_frags.bpf.o, whose program is in the
// xdp.frags section, and xdp.bpf.o, whose program is in xdp, and checks that
// only the first reached the kernel with BPF_F_XDP_HAS_FRAGS. The kernel
// keeps the flag with the program and refuses to mix programs with and
// without it in one program array: whichever program goes in first, it goes
// in again and the other fails with EINVAL. Kernels without the flag, 5.10
// among them, skip; the test learns that from the kernel BTF.
func TestXdpFragsLoad(t *testing.T) {
	if !kernelStructHasMember(t, "bpf_prog_aux", "xdp_has_frags") {
		t.Skip("kernel lacks BPF_F_XDP_HAS_FRAGS")
	}
	fragsObj := loadTestObject(t, progsDir+"/xdp_frags.bpf.o")
	defer BpfObjectClose(fragsObj)
	plainObj := loadTestObject(t, progsDir+"/xdp.bpf.o")
	defer BpfObjectClose(plainObj)

	frags := findProgram(t, fragsObj, "xdp_frags_pass")
	plain := findProgram(t, plainObj, "xdp_pass")
	if frags.progFlags != BPF_F_XDP_HAS_FRAGS || plain.progFlags != 0 {
		t.Fatalf("program flags %#x and %#x, want %#x and 0", frags.progFlags, plain.progFlags, BPF_F_XDP_HAS_FRAGS)
	}

	order := []struct {
		name         string
		first, other *BpfProgram
	}{
		{"frags first", frags, plain},
		{"plain first", plain, frags},
	}
	for _, tt := range order {
		t.Run(tt.name, func(t *testing.T) {
			fd, err := BpfMapCreate(BPF_MAP_TYPE_PROG_ARRAY, "frags_check", 4, 4, 3, nil)
			if err != nil {
				skipIfNotPermitted(t, err)
				t.Fatalf("create program array: %v", err)
			}
			defer unix.Close(fd)

			if err := setProgArraySlot(fd, 0, tt.first); err != nil {
				t.Fatalf("slot 0: %v", err)
			}
			if err := setProgArraySlot(fd, 1, tt.first); err != nil {
				t.Fatalf("slot 1, same program: %v", err)
			}
			if err := setProgArraySlot(fd, 2, tt.other); !errors.Is(err, unix.EINVAL) {
				t.Fatalf("slot 2, other program: %v, want EINVAL", err)
			}
		})
	}
}

// setProgArraySlot puts the descriptor of prog at index slot of the
// program array mapFD.
func setProgArraySlot(mapFD int, slot uint32, prog *BpfProgram) error {
	key := binary.NativeEndian.AppendUint32(nil, slot)
	value := binary.NativeEndian.AppendUint32(nil, uint32(BpfProgramFD(prog)))
	return sys.MapUpdateElem(mapFD, key, value, BPF_ANY)
}
