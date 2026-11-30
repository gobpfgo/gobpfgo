// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	objelf "github.com/gobpfgo/gobpfgo/internal/elf"
	"golang.org/x/sys/unix"
)

// mustRawData returns BtfRawData of b and fails the test on an error.
func mustRawData(t *testing.T, b *Btf) []byte {
	t.Helper()

	raw, err := BtfRawData(b)
	if err != nil {
		t.Fatalf("BtfRawData: %v", err)
	}
	return raw
}

// TestBtfRawDataParsed checks that a table nothing changed returns the
// bytes it was read from: BtfNew of kprobe.bpf.o's .BTF, BtfParse of the
// same bytes written as a raw BTF file, of a big-endian blob, which stays
// big-endian, and of the running kernel's vmlinux BTF when it is readable.
// Two calls return the same slice, the table's own.
func TestBtfRawDataParsed(t *testing.T) {
	o, err := objelf.Open(progsDir + "/kprobe.bpf.o")
	if err != nil {
		t.Fatalf("open kprobe.bpf.o: %v", err)
	}
	b := btfNewOf(t, o.BTF)
	raw := mustRawData(t, b)
	if !bytes.Equal(raw, o.BTF) {
		t.Errorf("BtfNew raw data = %x, want the .BTF %x", raw, o.BTF)
	}
	if again := mustRawData(t, b); &again[0] != &raw[0] {
		t.Errorf("BtfRawData returned a copy")
	}

	parsed, err := BtfParse(writeTemp(t, "kprobe.btf", o.BTF))
	if err != nil {
		t.Fatalf("BtfParse: %v", err)
	}
	if raw := mustRawData(t, parsed); !bytes.Equal(raw, o.BTF) {
		t.Errorf("BtfParse raw data = %x, want the file %x", raw, o.BTF)
	}

	big, err := btf.NewSpec(binary.BigEndian, []btf.Type{
		{Kind: btf.KindVoid},
		{NameOff: 1, Kind: btf.KindInt, SizeOrType: 4, Int: &btf.Int{Encoding: 32}},
	}, []byte("\x00int\x00"))
	if err != nil {
		t.Fatalf("big-endian NewSpec: %v", err)
	}
	parsed, err = BtfParse(writeTemp(t, "big.btf", big.Raw()))
	if err != nil {
		t.Fatalf("BtfParse of the big-endian blob: %v", err)
	}
	if raw := mustRawData(t, parsed); !bytes.Equal(raw, big.Raw()) {
		t.Errorf("big-endian raw data = %x, want %x", raw, big.Raw())
	}

	vmlinux, err := os.ReadFile(vmlinuxBTFPath)
	if err != nil {
		t.Logf("vmlinux BTF not read: %v", err)
		return
	}
	kernel, err := BtfParse(vmlinuxBTFPath)
	if err != nil {
		t.Fatalf("BtfParse(%s): %v", vmlinuxBTFPath, err)
	}
	if raw := mustRawData(t, kernel); !bytes.Equal(raw, vmlinux) {
		t.Errorf("vmlinux raw data differs from the file: %d bytes, want %d", len(raw), len(vmlinux))
	}
}

// TestBtfRawDataDedup checks the blob after BtfDedup of the BTF of
// link_a.bpf.o and link_b.bpf.o appended to each other, which repeats the
// types the two share: the input before, then libbpf's deduplicated blob,
// a new slice that leaves the one returned before as it was and that
// parses as BTF of its own, not split, with the deduplicated type count.
func TestBtfRawDataDedup(t *testing.T) {
	var want dedupConcatFixture
	readOracleJSON(t, "dedup-concat.json", &want)
	input := mustHex(t, want.Input)

	b := btfNewOf(t, input)
	before := mustRawData(t, b)
	if !bytes.Equal(before, input) {
		t.Fatalf("raw data before dedup = %x, want the input", before)
	}
	if err := BtfDedup(b, nil); err != nil {
		t.Fatalf("BtfDedup: %v", err)
	}
	after := mustRawData(t, b)
	if bytes.Equal(after, input) {
		t.Fatalf("raw data after dedup is the input")
	}
	if got := hex.EncodeToString(after); got != want.Output {
		t.Errorf("raw data after dedup = %s\nwant %s", got, want.Output)
	}
	if !bytes.Equal(before, input) {
		t.Errorf("BtfDedup changed the blob returned before it")
	}

	again := btfNewOf(t, bytes.Clone(after))
	if got := BtfTypeCnt(again); got != want.OutputTypeCnt || got >= want.InputTypeCnt {
		t.Errorf("deduplicated blob has %d types, want %d, fewer than %d", got, want.OutputTypeCnt, want.InputTypeCnt)
	}
	if got := again.spec.StartID(); got != 1 {
		t.Errorf("deduplicated blob starts at type %d, want 1: not split BTF", got)
	}
}

// TestBtfRawDataSplit checks that the table BtfParse reads from an ELF
// object with a .BTF.base returns its own blob, the .BTF with the .data
// DATASEC size BtfParse fills in, which is not loadable alone: BtfNew
// refuses it, since its string table continues the base's, while it parses
// again on top of the base.
func TestBtfRawDataSplit(t *testing.T) {
	baseBlob, splitBlob := btfBaseBlob(t), btfSplitBlob(t, 1)
	b, err := BtfParse(writeBTFObject(t, "split.o", baseBlob, splitBlob))
	if err != nil {
		t.Fatalf("BtfParse: %v", err)
	}
	raw := mustRawData(t, b)

	base, err := btf.Parse(baseBlob, binary.LittleEndian)
	if err != nil {
		t.Fatalf("parse base: %v", err)
	}
	want, err := btf.ParseSplit(splitBlob, binary.LittleEndian, base)
	if err != nil {
		t.Fatalf("parse split: %v", err)
	}
	if err := want.SetDatasecSize(want.Find(".data", btf.KindDatasec).ID, 8); err != nil {
		t.Fatalf("SetDatasecSize: %v", err)
	}
	if !bytes.Equal(raw, want.RawData()) {
		t.Errorf("raw data = %x\nwant the .BTF with the .data size %x", raw, want.RawData())
	}

	if _, err := BtfNew(bytes.Clone(raw)); !errors.Is(err, unix.EINVAL) {
		t.Errorf("BtfNew of the split blob alone = %v, want EINVAL", err)
	}
	again, err := btf.ParseSplit(raw, binary.LittleEndian, base)
	if err != nil {
		t.Fatalf("parse the raw data on the base: %v", err)
	}
	if again.TypeCnt() != b.spec.TypeCnt() {
		t.Errorf("raw data on the base has %d types, want %d", again.TypeCnt(), b.spec.TypeCnt())
	}
}

// TestBtfRawDataRefusals checks EINVAL for a nil and a freed table.
func TestBtfRawDataRefusals(t *testing.T) {
	raw, err := BtfRawData(nil)
	checkProgramError(t, err, "btf__raw_data", unix.EINVAL)
	if raw != nil {
		t.Errorf("nil table raw data = %x, want nil", raw)
	}

	b := btfNewOf(t, btfBaseBlob(t))
	BtfFree(b)
	raw, err = BtfRawData(b)
	checkProgramError(t, err, "btf__raw_data", unix.EINVAL)
	if raw != nil {
		t.Errorf("freed table raw data = %x, want nil", raw)
	}
}
