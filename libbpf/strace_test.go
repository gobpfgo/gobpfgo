// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/btf"
)

// tracedCall is one bpf() call of an strace transcript, normalized: cmd is
// the command, attr the attribute's fields in strace's order, size the
// attribute size the caller passed and result the return value. Values
// that change from run to run are replaced, as normalizeValue and
// normalizeResult describe, so two runs of the same load give the same
// calls.
type tracedCall struct {
	cmd    string
	attr   []callField
	size   string
	result string
}

// callField is one field of an attribute, its value normalized. A nested
// attribute's value is the rendered list of its own fields.
type callField struct {
	key, value string
}

// String renders c as one line in strace's shape.
func (c tracedCall) String() string {
	return fmt.Sprintf("%s %s, %s = %s", c.cmd, renderFields(c.attr), c.size, c.result)
}

// field returns the value of the top-level attribute field key and whether
// c has it.
func (c tracedCall) field(key string) (string, bool) {
	for _, f := range c.attr {
		if f.key == key {
			return f.value, true
		}
	}
	return "", false
}

// renderFields renders fields as strace prints a structure. An attribute
// strace prints as a single value, such as NULL, is one field without a
// key and is rendered as that value.
func renderFields(fields []callField) string {
	if len(fields) == 1 && fields[0].key == "" {
		return fields[0].value
	}
	parts := make([]string, len(fields))
	for i, f := range fields {
		parts[i] = f.value
		if f.key != "" {
			parts[i] = f.key + "=" + f.value
		}
	}
	return "{" + strings.Join(parts, ", ") + "}"
}

// straceArgs are the strace options of a transcript: follow every thread,
// record only bpf(), leave out signals and exit statuses, and print strings
// whole, so that a BTF blob can be compared byte for byte.
var straceArgs = []string{"-f", "-qq", "-e", "trace=bpf", "-e", "signal=none", "-s", "65536"}

// parseTrace parses the output of strace run with straceArgs. Each line is
// a thread id and one bpf() call. A call strace split around another
// thread's event, into an "<unfinished ...>" line and a "<... bpf
// resumed>" line, is put back together first. A "???(" line is skipped:
// strace writes it for a thread it finds in a system call it cannot name
// when the process exits, which a Go process with idle threads sometimes
// has, and the load's bpf() calls have all returned by then.
func parseTrace(trace string) ([]tracedCall, error) {
	if strings.TrimSpace(trace) == "" {
		return nil, errors.New("no bpf() calls")
	}
	var calls []tracedCall
	unfinished := make(map[string]string)
	for _, line := range strings.Split(strings.TrimSpace(trace), "\n") {
		tid, text, ok := strings.Cut(line, " ")
		if !ok {
			return nil, fmt.Errorf("no thread id: %q", line)
		}
		text = strings.TrimLeft(text, " ")
		if strings.HasPrefix(text, "???(") {
			continue
		}
		if head, ok := strings.CutSuffix(text, " <unfinished ...>"); ok {
			unfinished[tid] = head
			continue
		}
		if tail, ok := strings.CutPrefix(text, "<... bpf resumed>"); ok {
			text = unfinished[tid] + tail
			delete(unfinished, tid)
		}
		call, err := parseCall(text)
		if err != nil {
			return nil, fmt.Errorf("%w: %q", err, line)
		}
		calls = append(calls, call)
	}
	if len(unfinished) != 0 {
		return nil, fmt.Errorf("%d calls never resumed", len(unfinished))
	}
	return calls, nil
}

// parseCall parses `bpf(CMD, ATTR, SIZE) = RESULT`, where strace pads a
// short call with spaces before the '='.
func parseCall(text string) (tracedCall, error) {
	rest, ok := strings.CutPrefix(text, "bpf(")
	if !ok {
		return tracedCall{}, errors.New("not a bpf() call")
	}
	end := closingParen(rest)
	if end < 0 {
		return tracedCall{}, errors.New("unbalanced call")
	}
	result, ok := strings.CutPrefix(strings.TrimLeft(rest[end+1:], " "), "= ")
	if !ok {
		return tracedCall{}, errors.New("no result")
	}
	args := splitTopLevel(rest[:end])
	if len(args) != 3 {
		return tracedCall{}, fmt.Errorf("%d arguments, want 3", len(args))
	}
	return tracedCall{
		cmd:    args[0],
		attr:   parseFields(args[1]),
		size:   args[2],
		result: normalizeResult(result),
	}, nil
}

// closingParen returns the index in s of the ')' that closes the call's
// argument list, skipping nested brackets and quoted strings, or -1.
func closingParen(s string) int {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"':
			i = stringEnd(s, i)
		case '(', '{', '[':
			depth++
		case ')', '}', ']':
			if depth == 0 {
				return i
			}
			depth--
		}
	}
	return -1
}

// stringEnd returns the index of the quote that ends the string starting
// at s[start], skipping backslash escapes, or the last index of s.
func stringEnd(s string, start int) int {
	for i := start + 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			return i
		}
	}
	return len(s) - 1
}

// splitTopLevel splits s at the ", " separators that are outside brackets
// and quoted strings, as strace separates arguments and fields.
func splitTopLevel(s string) []string {
	var parts []string
	depth, start := 0, 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"':
			i = stringEnd(s, i)
		case '(', '{', '[':
			depth++
		case ')', '}', ']':
			depth--
		case ',':
			if depth == 0 {
				parts = append(parts, strings.TrimSpace(s[start:i]))
				start = i + 1
			}
		}
	}
	return append(parts, strings.TrimSpace(s[start:]))
}

// parseFields parses a `{key=value, ...}` attribute. An attribute strace
// prints otherwise, such as NULL, and a part of a structure without a key,
// such as the "..." of one strace cut short, are fields without a key.
func parseFields(s string) []callField {
	inner, ok := strings.CutPrefix(s, "{")
	if !ok {
		return []callField{{value: normalizeValue("", s)}}
	}
	inner = strings.TrimSuffix(inner, "}")
	var fields []callField
	for _, part := range splitTopLevel(inner) {
		key, value, ok := strings.Cut(part, "=")
		if !ok {
			key, value = "", part
		}
		fields = append(fields, callField{key: key, value: normalizeValue(key, value)})
	}
	return fields
}

var straceAddress = regexp.MustCompile(`^0x[0-9a-f]+$`)

// normalizeValue replaces what changes from run to run in the value of the
// field key: a descriptor other than 0, which means none, is "<fd>", and a
// user space address is "<ptr>", while NULL stays. A BTF blob is named by
// btfLabel. Everything else is kept as strace printed it.
func normalizeValue(key, value string) string {
	switch {
	case strings.HasPrefix(value, "{"):
		return renderFields(parseFields(value))
	case (key == "fd" || strings.HasSuffix(key, "_fd")) && isPositive(value):
		return "<fd>"
	case straceAddress.MatchString(value):
		return "<ptr>"
	case key == "btf" && isWholeString(value):
		return btfLabel(decodeStraceString(value))
	}
	return value
}

// normalizeResult keeps an error's errno name, without strace's text for
// it, and replaces a descriptor with "<fd>": every positive bpf() result
// is a descriptor.
func normalizeResult(result string) string {
	if errno, ok := strings.CutPrefix(result, "-1 "); ok {
		name, _, _ := strings.Cut(errno, " ")
		return "-1 " + name
	}
	if isPositive(result) {
		return "<fd>"
	}
	return result
}

func isPositive(s string) bool {
	n, err := strconv.ParseInt(s, 10, 64)
	return err == nil && n > 0
}

// isWholeString reports whether value is a quoted string that strace did
// not cut at its -s limit, which it marks with "..." after the quote.
func isWholeString(value string) bool {
	return len(value) >= 2 && value[0] == '"' && stringEnd(value, 0) == len(value)-1
}

// decodeStraceString returns the bytes of a string strace printed with C
// escapes: \t, \n, \v, \f, \r, \" and \\, and an octal escape of one to
// three digits for every other byte that is not printable.
func decodeStraceString(quoted string) []byte {
	s := quoted[1 : len(quoted)-1]
	var out []byte
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			out = append(out, s[i])
			continue
		}
		i++
		if c, ok := straceEscapes[s[i]]; ok {
			out = append(out, c)
			continue
		}
		n, end := 0, i
		for end < len(s) && end < i+3 && s[end] >= '0' && s[end] <= '7' {
			n = n*8 + int(s[end]-'0')
			end++
		}
		if end == i {
			// Not an escape strace writes: keep it as it is.
			out = append(out, '\\', s[i])
			continue
		}
		out = append(out, byte(n))
		i = end - 1
	}
	return out
}

var straceEscapes = map[byte]byte{'t': '\t', 'n': '\n', 'v': '\v', 'f': '\f', 'r': '\r', '"': '"', '\\': '\\'}

// btfLabel names a BTF blob: the libbpf feature probe that sends it, or its
// size and the start of its SHA-256, which is enough to tell two blobs
// apart; the raw traces have the bytes.
func btfLabel(blob []byte) string {
	if name, ok := probeBTFNames()[string(blob)]; ok {
		return "<" + name + ">"
	}
	sum := sha256.Sum256(blob)
	return fmt.Sprintf("<%d bytes, sha256 %x>", len(blob), sum[:6])
}

// probeBTFNames maps the BTF blob of each of libbpf's BTF feature probes to
// the probe's name. The blobs are the port's, which the transcript shows
// libbpf sends byte for byte, and probe_kern_btf's, which the port does not
// run.
func probeBTFNames() map[string]string {
	return map[string]string{
		string(kernBTFProbeBTF()):       "probe_kern_btf",
		string(funcBTF(btf.FuncStatic)): "probe_kern_btf_func",
		string(funcBTF(btf.FuncGlobal)): "probe_kern_btf_func_global",
		string(datasecBTF()):            "probe_kern_btf_datasec",
		string(qmarkDatasecBTF()):       "probe_kern_btf_qmark_datasec",
		string(floatBTF()):              "probe_kern_btf_float",
		string(declTagBTF()):            "probe_kern_btf_decl_tag",
		string(typeTagBTF()):            "probe_kern_btf_type_tag",
		string(enum64BTF()):             "probe_kern_btf_enum64",
		string(layoutBTF()):             "probe_kern_btf_layout",
		string(argCtxTagBTF()):          "probe_kern_arg_ctx_tag",
	}
}

// kernBTFProbeBTF returns the BTF of libbpf's probe_kern_btf: one signed
// int named int.
func kernBTFProbeBTF() []byte {
	types := []uint32{
		// [1] INT int: signed, 32 bits, 4 bytes.
		1, btfTypeInfo(btf.KindInt, 0), 4, 1<<24 | 32,
	}
	return rawBTF(types, "\x00int\x00")
}

// TestParseTrace parses lines strace wrote for libbpf's load of
// kprobe.bpf.o, a call strace split around another thread's call, a string
// with a comma and braces, a short call strace padded, an attribute it
// printed as an address and the line of a thread caught at exit, and checks
// each normalized call.
func TestParseTrace(t *testing.T) {
	trace := strings.Join([]string{
		`2357012 bpf(BPF_TOKEN_CREATE, {token_create={flags=0, bpffs_fd=3}}, 8) = -1 EOPNOTSUPP (Operation not supported)`,
		`2357012 bpf(BPF_BTF_LOAD, {btf="\237\353\1\0 \0\0\0\0\0\0\0\20\0\0\0\20\0\0\0\5\0\0\0\0\0\0\0\0\0\0\0\1\0\0\0\0\0\0\1\4\0\0\0 \0\0\1\0int\0", btf_log_buf=NULL, btf_size=53, btf_log_size=0, btf_log_level=0, btf_log_true_size=0, btf_flags=0, btf_token_fd=0}, 40) = 3`,
		`2357012 bpf(BPF_PROG_LOAD, {prog_type=BPF_PROG_TYPE_KPROBE, insn_cnt=12, insns=0x562e7a931760, license="GPL", log_buf=NULL, kern_version=KERNEL_VERSION(6, 18, 63), prog_name="handle_open", prog_btf_fd=3, attach_prog_fd=0}, 168) = 5`,
		`2354843 bpf(BPF_OBJ_GET_INFO_BY_FD, {info={bpf_fd=4, info_len=104, info=0x6a348443f0}}, 16) = 0`,
		`7 bpf(BPF_MAP_CREATE, {map_type=BPF_MAP_TYPE_ARRAY, map_name="a, {b}" <unfinished ...>`,
		`8   bpf(BPF_BTF_LOAD, {btf="", btf_size=0}, 40) = -1 EINVAL (Invalid argument)`,
		`7 <... bpf resumed>, btf_fd=0}, 92) = 9`,
		`7 bpf(BPF_MAP_FREEZE, NULL, 0)    = -1 EINVAL (Invalid argument)`,
		`7 bpf(0x30 /* BPF_??? */, 0x7ffd5e8c1230, 16) = -1 EINVAL (Invalid argument)`,
		`9 ???( <detached ...>`,
	}, "\n")
	want := []string{
		`BPF_TOKEN_CREATE {token_create={flags=0, bpffs_fd=<fd>}}, 8 = -1 EOPNOTSUPP`,
		`BPF_BTF_LOAD {btf=<probe_kern_btf>, btf_log_buf=NULL, btf_size=53, btf_log_size=0, btf_log_level=0, btf_log_true_size=0, btf_flags=0, btf_token_fd=0}, 40 = <fd>`,
		`BPF_PROG_LOAD {prog_type=BPF_PROG_TYPE_KPROBE, insn_cnt=12, insns=<ptr>, license="GPL", log_buf=NULL, kern_version=KERNEL_VERSION(6, 18, 63), prog_name="handle_open", prog_btf_fd=<fd>, attach_prog_fd=0}, 168 = <fd>`,
		`BPF_OBJ_GET_INFO_BY_FD {info={bpf_fd=<fd>, info_len=104, info=<ptr>}}, 16 = 0`,
		`BPF_BTF_LOAD {btf=<0 bytes, sha256 e3b0c44298fc>, btf_size=0}, 40 = -1 EINVAL`,
		`BPF_MAP_CREATE {map_type=BPF_MAP_TYPE_ARRAY, map_name="a, {b}", btf_fd=0}, 92 = <fd>`,
		`BPF_MAP_FREEZE NULL, 0 = -1 EINVAL`,
		`0x30 /* BPF_??? */ <ptr>, 16 = -1 EINVAL`,
	}

	calls, err := parseTrace(trace)
	if err != nil {
		t.Fatal(err)
	}
	if len(calls) != len(want) {
		t.Fatalf("%d calls, want %d", len(calls), len(want))
	}
	for i, c := range calls {
		if c.String() != want[i] {
			t.Errorf("call %d:\n got  %s\n want %s", i+1, c, want[i])
		}
	}
}

// TestParseTraceRefuses checks that a line that is not a whole bpf() call
// fails the parse instead of being skipped.
func TestParseTraceRefuses(t *testing.T) {
	for _, trace := range []string{
		"",
		`7 +++ exited with 0 +++`,
		`7 bpf(BPF_MAP_CREATE, {map_type=BPF_MAP_TYPE_ARRAY <unfinished ...>`,
		`7 bpf(BPF_MAP_CREATE, {map_type=BPF_MAP_TYPE_ARRAY}, 92`,
		`bpf(BPF_MAP_CREATE, {}, 92) = 3`,
	} {
		if calls, err := parseTrace(trace); err == nil {
			t.Errorf("%q parsed as %v", trace, calls)
		}
	}
}

// TestDecodeStraceString checks the escapes strace writes in a string,
// among them an octal escape followed by a digit, which strace writes with
// three digits.
func TestDecodeStraceString(t *testing.T) {
	for _, tc := range []struct {
		quoted string
		want   []byte
	}{
		{`"\237\353\1\0 "`, []byte{0x9f, 0xeb, 1, 0, ' '}},
		{`"\0000\0002"`, []byte{0, '0', 0, '2'}},
		{`"\t\n\v\f\r\"\\"`, []byte("\t\n\v\f\r\"\\")},
		{`"a\q"`, []byte(`a\q`)},
		{`""`, nil},
	} {
		if got := decodeStraceString(tc.quoted); !bytes.Equal(got, tc.want) {
			t.Errorf("%s = %q, want %q", tc.quoted, got, tc.want)
		}
	}
}
