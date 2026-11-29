// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"path/filepath"
	"slices"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	"github.com/gobpfgo/gobpfgo/internal/elf"
	"golang.org/x/sys/unix"
)

// dedupObjectsFixture is the part of dedup.json BtfDedup replays: libbpf's
// btf__dedup of each fixture object's .BTF with its .BTF.ext.
type dedupObjectsFixture struct {
	Objects []struct {
		Object string `json:"object"`
		Errno  int32  `json:"errno"`
		BTF    string `json:"btf"`
		BTFExt string `json:"btf_ext"`
	} `json:"objects"`
}

// dedupConcatFixture is dedup-concat.json: the .BTF of objects appended to
// each other with btf__add_btf and parsed again, its type count, and
// libbpf's btf__dedup of it, with the type count and the blob after.
type dedupConcatFixture struct {
	Objects       []string `json:"objects"`
	Input         string   `json:"input"`
	InputTypeCnt  int      `json:"input_type_cnt"`
	Errno         int32    `json:"errno"`
	OutputTypeCnt int      `json:"output_type_cnt"`
	Output        string   `json:"output"`
}

// mustHex decodes the hex string s of the fixture.
func mustHex(t *testing.T, s string) []byte {
	t.Helper()

	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("decode hex: %v", err)
	}
	return b
}

// btfNewOf parses data with BtfNew, as btf__new reads a blob.
func btfNewOf(t *testing.T, data []byte) *Btf {
	t.Helper()

	b, err := BtfNew(data)
	if err != nil {
		t.Fatalf("BtfNew: %v", err)
	}
	return b
}

// TestBtfDedupOracleObjects deduplicates the .BTF of each object of
// dedup.json, read with BtfNew, with its .BTF.ext and compares both
// sections, byte for byte, with libbpf's btf__dedup.
func TestBtfDedupOracleObjects(t *testing.T) {
	var f dedupObjectsFixture
	readOracleJSON(t, "dedup.json", &f)
	for _, want := range f.Objects {
		t.Run(want.Object, func(t *testing.T) {
			o, err := elf.Open(filepath.Join(progsDir, want.Object))
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			b := btfNewOf(t, o.BTF)
			ext := bytes.Clone(o.BTFExt)

			if err := BtfDedup(b, &BtfDedupOpts{Ext: ext}); errno32(err) != want.Errno {
				t.Fatalf("BtfDedup = %v, want errno %d", err, want.Errno)
			}
			if got := hex.EncodeToString(b.spec.Raw()); got != want.BTF {
				t.Errorf(".BTF = %s\nwant %s", got, want.BTF)
			}
			if got := hex.EncodeToString(ext); got != want.BTFExt {
				t.Errorf(".BTF.ext = %s\nwant %s", got, want.BTFExt)
			}
		})
	}
}

// TestBtfDedupConcatOracle deduplicates the BTF of link_a.bpf.o and
// link_b.bpf.o appended to each other, which repeats the types the two
// share, and compares the type counts before and after and the blob with
// libbpf's btf__dedup: the BTF shrinks.
func TestBtfDedupConcatOracle(t *testing.T) {
	var want dedupConcatFixture
	readOracleJSON(t, "dedup-concat.json", &want)

	b := btfNewOf(t, mustHex(t, want.Input))
	if got := BtfTypeCnt(b); got != want.InputTypeCnt {
		t.Fatalf("type count before = %d, want %d", got, want.InputTypeCnt)
	}
	if err := BtfDedup(b, nil); errno32(err) != want.Errno {
		t.Fatalf("BtfDedup = %v, want errno %d", err, want.Errno)
	}
	if got := BtfTypeCnt(b); got != want.OutputTypeCnt || got >= want.InputTypeCnt {
		t.Errorf("type count after = %d, want %d, fewer than %d", got, want.OutputTypeCnt, want.InputTypeCnt)
	}
	if got := hex.EncodeToString(b.spec.Raw()); got != want.Output {
		t.Errorf("blob = %s\nwant %s", got, want.Output)
	}
}

// mergedLinkerBTF returns the BTF and .BTF.ext the linker merged from the
// named objects of testdata/progs, before its dedup.
func mergedLinkerBTF(t *testing.T, names ...string) (*Btf, []byte) {
	t.Helper()

	l, err := BpfLinkerNew(filepath.Join(t.TempDir(), "linked.bpf.o"), nil)
	mustSucceed(t, "BpfLinkerNew", err)
	t.Cleanup(func() { BpfLinkerFree(l) })
	for _, name := range names {
		mustSucceed(t, name, BpfLinkerAddFile(l, filepath.Join(progsDir, name), nil))
	}
	b, ext, err := l.out.mergedBTF()
	mustSucceed(t, "mergedBTF", err)
	return b, ext
}

// linkerSectionHex returns the hex contents of section name in the linker
// fixture f.
func linkerSectionHex(t *testing.T, f linkerFixture, name string) string {
	t.Helper()

	for _, s := range f.Sections {
		if s.Name == name {
			return s.Data
		}
	}
	t.Fatalf("fixture has no %s section", name)
	return ""
}

// TestBtfDedupLinkedExt deduplicates the BTF the linker merged from
// link_a.bpf.o and link_b.bpf.o, whose shared types are there twice, with
// its .BTF.ext. The BTF shrinks; every function, line and CO-RE record
// still names the same type, strings and access as before; and both
// sections equal those of libbpf's linker, whose btf__dedup is the last
// step of the merge.
func TestBtfDedupLinkedExt(t *testing.T) {
	want := loadLinkerFixture(t, "linker-merge.json")
	b, ext := mergedLinkerBTF(t, want.Objects...)
	before := BtfTypeCnt(b)
	records := describeExtRecords(t, "merged", b.spec, ext, nil)

	mustSucceed(t, "BtfDedup", BtfDedup(b, &BtfDedupOpts{Ext: ext}))
	if after := BtfTypeCnt(b); after >= before {
		t.Errorf("type count %d after the dedup, want fewer than %d", after, before)
	}
	if got := describeExtRecords(t, "deduped", b.spec, ext, nil); !slices.Equal(got, records) {
		t.Errorf("records after the dedup:\n%q\nwant\n%q", got, records)
	}
	if got := hex.EncodeToString(b.spec.Raw()); got != linkerSectionHex(t, want, ".BTF") {
		t.Errorf(".BTF differs from libbpf's linker")
	}
	if got := hex.EncodeToString(ext); got != linkerSectionHex(t, want, ".BTF.ext") {
		t.Errorf(".BTF.ext differs from libbpf's linker")
	}
}

// TestBtfDedupRefusals checks the refusals: EINVAL for a nil and a freed
// BTF, EOPNOTSUPP for split BTF, here a pointer type on kprobe.bpf.o's BTF
// as its base, and EINVAL for a .BTF.ext whose record names a type past
// the table.
func TestBtfDedupRefusals(t *testing.T) {
	if err := BtfDedup(nil, nil); !errors.Is(err, unix.EINVAL) {
		t.Errorf("nil: %v, want EINVAL", err)
	}
	freed := btfNewOf(t, readELFSection(t, filepath.Join(progsDir, "kprobe.bpf.o"), ".BTF"))
	BtfFree(freed)
	if err := BtfDedup(freed, nil); !errors.Is(err, unix.EINVAL) {
		t.Errorf("freed: %v, want EINVAL", err)
	}

	base := btfNewOf(t, readELFSection(t, filepath.Join(progsDir, "kprobe.bpf.o"), ".BTF"))
	own, err := btf.NewSpec(binary.LittleEndian, []btf.Type{{Kind: btf.KindVoid}, {Kind: btf.KindPtr, SizeOrType: 1}}, []byte{0})
	mustSucceed(t, "NewSpec", err)
	split, err := btf.ParseSplit(own.Raw(), binary.LittleEndian, base.spec)
	mustSucceed(t, "ParseSplit", err)
	if err := BtfDedup(&Btf{spec: split}, nil); !errors.Is(err, unix.EOPNOTSUPP) {
		t.Errorf("split: %v, want EOPNOTSUPP", err)
	}

	o, err := elf.Open(filepath.Join(progsDir, "kprobe.bpf.o"))
	mustSucceed(t, "open kprobe.bpf.o", err)
	ext := bytes.Clone(o.BTFExt)
	breakFirstFuncInfo(t, ext)
	if err := BtfDedup(btfNewOf(t, o.BTF), &BtfDedupOpts{Ext: ext}); !errors.Is(err, unix.EINVAL) {
		t.Errorf("record past the table: %v, want EINVAL", err)
	}
}

// Offsets in a .BTF.ext section: the header length and the function
// records' offset after the header, and in the function subsection the
// first record's type, after the record size, the first section's name and
// record count, and the record's instruction offset.
const (
	btfExtOffHdrLen      = 4
	btfExtOffFuncInfoOff = 8
	funcInfoOffFirstType = 4 + 8 + 4
)

// breakFirstFuncInfo makes the first function record of the .BTF.ext
// section ext name a type ID no fixture BTF has.
func breakFirstFuncInfo(t *testing.T, ext []byte) {
	t.Helper()

	le := binary.LittleEndian
	off := le.Uint32(ext[btfExtOffHdrLen:]) + le.Uint32(ext[btfExtOffFuncInfoOff:]) + funcInfoOffFirstType
	if int(off)+4 > len(ext) {
		t.Fatalf(".BTF.ext of %d bytes has no function record", len(ext))
	}
	le.PutUint32(ext[off:], 1<<24)
}
