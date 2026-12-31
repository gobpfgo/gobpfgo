// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

package btf

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"syscall"
	"testing"
)

// btfParseFixture is testdata/oracle/btf-parse.json: libbpf's btf__new of
// blobs with bad references, names, string sections and section headers,
// and of hand-written blobs with a type that the kind layout section sizes,
// and libbpf's re-encoding of blobs with a kind layout section, and its
// dedup of them or the errno the dedup fails with.
type btfParseFixture struct {
	Parse []struct {
		Name    string `json:"name"`
		BTF     string `json:"btf"`
		Errno   int    `json:"errno"`
		Warning string `json:"warning"`
	} `json:"parse"`
	Layout []struct {
		Name       string `json:"name"`
		BigEndian  bool   `json:"big_endian"`
		BTF        string `json:"btf"`
		Parsed     string `json:"parsed"`
		Added      string `json:"added"`
		DedupErrno int    `json:"dedup_errno"`
		Deduped    string `json:"deduped"`
	} `json:"layout"`
}

func loadBtfParseFixture(t *testing.T) btfParseFixture {
	t.Helper()

	data, err := os.ReadFile("../../testdata/oracle/btf-parse.json")
	if err != nil {
		t.Fatalf("read btf-parse fixture: %v", err)
	}
	var f btfParseFixture
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatalf("parse btf-parse fixture: %v", err)
	}
	return f
}

// TestParseOracle parses every blob libbpf's btf__new took or refused, in
// the byte order of its magic: the port refuses the same ones with
// libbpf's errno, and with libbpf's warning as its message where libbpf
// warns. A prototype's return type past the table is refused too, as
// upstream libbpf now checks it like its parameters'.
func TestParseOracle(t *testing.T) {
	for _, want := range loadBtfParseFixture(t).Parse {
		t.Run(want.Name, func(t *testing.T) {
			blob := decodeHex(t, want.BTF)
			var order binary.ByteOrder = binary.LittleEndian
			if len(blob) >= 2 && binary.BigEndian.Uint16(blob) == 0xeb9f {
				order = binary.BigEndian
			}
			_, err := Parse(blob, order)
			if want.Errno == 0 {
				mustSucceed(t, "Parse", err)
				return
			}
			if !errors.Is(err, syscall.Errno(want.Errno)) {
				t.Fatalf("Parse = %v, want errno %d", err, want.Errno)
			}
			if want.Warning != "" && !strings.HasPrefix(err.Error(), want.Warning+": ") {
				t.Errorf("Parse = %q, want libbpf's %q", err, want.Warning)
			}
		})
	}
}

// TestLayoutOracle parses blobs with libbpf's kind layout section in both
// byte orders, among them blobs with the LOC kinds and one with a type the
// layout section sizes, and one whose header has layout_off without a
// section, and compares with libbpf byte for byte: Raw after the parse, the
// blob rebuilt after adding a pointer and a variable, where the layout
// section moves after the new types unchanged, and the blob after dedup,
// or the errno the dedup fails with.
func TestLayoutOracle(t *testing.T) {
	for _, want := range loadBtfParseFixture(t).Layout {
		t.Run(want.Name, func(t *testing.T) {
			var order binary.ByteOrder = binary.LittleEndian
			if want.BigEndian {
				order = binary.BigEndian
			}
			blob := decodeHex(t, want.BTF)

			spec := parseOrder(t, blob, order)
			checkRaw(t, "parsed", spec, want.Parsed)
			_, err := spec.AddPtr(1)
			mustSucceed(t, "AddPtr", err)
			_, err = spec.AddVar("added", VarGlobalAllocated, 1)
			mustSucceed(t, "AddVar", err)
			checkRaw(t, "added", spec, want.Added)

			spec = parseOrder(t, blob, order)
			_, err = spec.Dedup(nil)
			if want.DedupErrno != 0 {
				if !errors.Is(err, syscall.Errno(want.DedupErrno)) {
					t.Fatalf("Dedup = %v, want errno %d", err, want.DedupErrno)
				}
				return
			}
			mustSucceed(t, "Dedup", err)
			checkRaw(t, "deduped", spec, want.Deduped)
		})
	}
}

// checkRaw compares spec's blob with want, libbpf's in hex, and parses it
// again, so the rebuilt header and sections hold together.
func checkRaw(t *testing.T, what string, spec *Spec, want string) {
	t.Helper()

	if got := hex.EncodeToString(spec.Raw()); got != want {
		t.Fatalf("%s blob =\n%s\nwant\n%s", what, got, want)
	}
	again := parseOrder(t, spec.Raw(), spec.ByteOrder)
	if again.Header != spec.Header {
		t.Errorf("%s header %+v parses as %+v", what, spec.Header, again.Header)
	}
}

// TestParseSplitSanity parses split BTF whose types refer to a base type,
// one of their own and a type ID past both, which ParseSplit refuses with
// libbpf's message.
func TestParseSplitSanity(t *testing.T) {
	order := binary.LittleEndian
	strs, off := testStrings("int")
	base := buildSpecOrder(t, order, []Type{{Kind: KindVoid}, {NameOff: off["int"], Kind: KindInt, SizeOrType: 4, Int: &Int{Encoding: 32}}}, string(strs))

	split := func(ref uint32) []byte {
		built, err := NewSpec(order, []Type{{Kind: KindVoid}, {Kind: KindPtr, SizeOrType: 1}, {Kind: KindPtr, SizeOrType: ref}}, []byte{0})
		mustSucceed(t, "NewSpec", err)
		return built.Raw()
	}
	if _, err := ParseSplit(split(2), order, base); err != nil {
		t.Fatalf("ParseSplit of references to the base and the split types: %v", err)
	}
	_, err := ParseSplit(split(4), order, base)
	if !errors.Is(err, syscall.EINVAL) || !strings.HasPrefix(err.Error(), "btf: type [3]: invalid referenced type ID 4: ") {
		t.Fatalf("ParseSplit of a reference past the table = %v, want libbpf's EINVAL", err)
	}
}
