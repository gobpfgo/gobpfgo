// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// transcriptChildEnv, when set to the path of an object, makes the test
// binary open and load that object and exit instead of running the tests,
// so that TestLoadTranscript can record the port's bpf() calls under
// strace; see transcriptChild.
const transcriptChildEnv = "GOBPFGO_TEST_TRANSCRIPT"

const (
	// transcriptObject is the object both libraries load.
	transcriptObject = "../testdata/progs/kprobe.bpf.o"
	// transcriptHarness opens and loads an object with the pinned libbpf;
	// make -C oracle transcript builds it.
	transcriptHarness = "../oracle/build/transcript"
)

// transcriptChild opens the object at path with default options, loads it
// and closes it, as the harness does with libbpf, and returns the exit
// status.
func transcriptChild(path string) int {
	obj, err := BpfObjectOpenFile(path, nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer BpfObjectClose(obj)

	if err := BpfObjectLoad(obj); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

// transcriptSide is the library whose transcript has a call the other's
// does not.
type transcriptSide string

const (
	libbpfOnly transcriptSide = "libbpf"
	portOnly   transcriptSide = "gobpfgo"
)

// callPattern matches a normalized call by its command, its attribute size
// when size is set, and the value of each field in fields.
type callPattern struct {
	cmd    string
	size   string
	fields []callField
}

func (p callPattern) matches(c tracedCall) bool {
	if c.cmd != p.cmd || p.size != "" && c.size != p.size {
		return false
	}
	for _, want := range p.fields {
		if got, ok := c.field(want.key); !ok || got != want.value {
			return false
		}
	}
	return true
}

func (p callPattern) String() string {
	s := p.cmd + " " + renderFields(p.fields)
	if p.size != "" {
		s += ", " + p.size
	}
	return s
}

// transcriptAllowance is a call that only one library makes in the load,
// why, and the DEVIATIONS item that records the difference. When after is
// set, the call must come right after a call that matches it, for a call
// both libraries make in different places.
type transcriptAllowance struct {
	side      transcriptSide
	call      callPattern
	after     *callPattern
	reason    string
	deviation int
}

// matches returns the indexes of the calls a matches in calls, a side's
// transcript.
func (a transcriptAllowance) matches(calls []tracedCall) []int {
	var found []int
	for i, c := range calls {
		if !a.call.matches(c) {
			continue
		}
		if a.after != nil && (i == 0 || !a.after.matches(calls[i-1])) {
			continue
		}
		found = append(found, i)
	}
	return found
}

// transcriptAllowances are all the calls of the kprobe.bpf.o load that one
// library makes and the other does not, or makes in another place. Each
// removes exactly one call from its side's transcript, and the test fails
// when it matches none or several, so a call the port starts or stops
// making or moves, or one libbpf no longer makes, fails until this table
// follows it.
var transcriptAllowances = []transcriptAllowance{
	{
		side:      libbpfOnly,
		call:      callPattern{cmd: "BPF_TOKEN_CREATE"},
		reason:    "bpf_object_prepare_token tries a BPF token from /sys/fs/bpf and goes on without one; the port does not create tokens",
		deviation: 55,
	},
	{
		side:      libbpfOnly,
		call:      callPattern{cmd: "BPF_PROG_LOAD", size: "148", fields: []callField{{"prog_type", "BPF_PROG_TYPE_SOCKET_FILTER"}, {"prog_name", `""`}}},
		reason:    "probe_memcg_account, which bump_rlimit_memlock runs to decide whether to raise RLIMIT_MEMLOCK; the port leaves the limit to the caller",
		deviation: 55,
	},
	{
		side:      libbpfOnly,
		call:      callPattern{cmd: "BPF_PROG_LOAD", size: "168", fields: []callField{{"prog_type", "BPF_PROG_TYPE_SOCKET_FILTER"}, {"prog_name", `""`}}},
		reason:    "the trivial socket filter of bpf_object__probe_loading, which fails the load early on a kernel that loads no BPF; the port fails at its first map or program instead",
		deviation: 55,
	},
	{
		side:      libbpfOnly,
		call:      callPattern{cmd: "BPF_BTF_LOAD", fields: []callField{{"btf", "<probe_kern_btf_func>"}}},
		reason:    "reloc_prog_func_and_line_info asks for BTF functions before it keeps the func and line records; the port does not gate the records on them and asks first in the sanitizer, the gobpfgo entry below",
		deviation: 34,
	},
	{
		side:      libbpfOnly,
		call:      callPattern{cmd: "BPF_PROG_LOAD", fields: []callField{{"prog_name", `"libbpf_nametest"`}}},
		reason:    "probe_kern_prog_name, which bpf_prog_load runs before it sends the first name; every kernel since 4.15 takes names",
		deviation: 55,
	},
	{
		side:      libbpfOnly,
		call:      callPattern{cmd: "BPF_BTF_LOAD", fields: []callField{{"btf", "<probe_kern_btf>"}}},
		reason:    "probe_kern_btf, which bpf_object__sanitize_and_load_btf runs first; every kernel since 4.18 loads BTF",
		deviation: 55,
	},
	{
		side:      portOnly,
		call:      callPattern{cmd: "BPF_BTF_LOAD", fields: []callField{{"btf", "<probe_kern_btf_func>"}}},
		after:     &callPattern{cmd: "BPF_BTF_LOAD", fields: []callField{{"btf", "<probe_kern_btf_float>"}}},
		reason:    "the port's BTF function probe, which the sanitizer runs after the float probe, where libbpf has the answer from its relocation",
		deviation: 34,
	},
}

// TestLoadTranscript records the bpf() calls of the open and load of
// kprobe.bpf.o with default options, by libbpf through the transcript
// harness and by the port through this test binary, each under strace, and
// compares them. Both transcripts are normalized as normalizeValue and
// normalizeResult describe, the calls of transcriptAllowances are removed,
// and every remaining call must match in order: the command, the attribute
// size, every attribute field, the BTF bytes, and the errno or the kind of
// result. strace does not decode instructions, so their count is compared
// and not their code. It needs root, strace and the harness, and skips
// without them; the raw traces are kept when it fails.
func TestLoadTranscript(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	strace, err := exec.LookPath("strace")
	if err != nil {
		t.Skip("needs strace")
	}
	if _, err := os.Stat(transcriptHarness); err != nil {
		t.Skipf("needs the harness: make -C oracle transcript (%v)", err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	dir := traceDir(t)
	libbpfCalls := traceLoad(t, strace, filepath.Join(dir, "libbpf.trace"), nil, transcriptHarness, transcriptObject)
	// A preemption signal during BPF_PROG_LOAD makes the verifier return
	// EAGAIN, and the retry would add a call libbpf does not make.
	env := append(os.Environ(), transcriptChildEnv+"="+transcriptObject, "GODEBUG=asyncpreemptoff=1")
	portCalls := traceLoad(t, strace, filepath.Join(dir, "gobpfgo.trace"), env, self)

	libbpfCalls = removeAllowed(t, libbpfCalls, libbpfOnly)
	portCalls = removeAllowed(t, portCalls, portOnly)
	requireObjectCalls(t, libbpfCalls)
	compareTranscripts(t, libbpfCalls, portCalls)
}

// traceDir returns a new directory for the raw traces. It is removed after
// the test, unless the test failed.
func traceDir(t *testing.T) string {
	t.Helper()

	dir, err := os.MkdirTemp("", "gobpfgo-transcript-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("raw traces kept in %s", dir)
			return
		}
		os.RemoveAll(dir)
	})
	return dir
}

// traceLoad runs args under strace with straceArgs and the environment env,
// nil for the test's own, writes the trace to out and returns its calls.
func traceLoad(t *testing.T, strace, out string, env []string, args ...string) []tracedCall {
	t.Helper()

	cmd := exec.Command(strace, slices.Concat(straceArgs, []string{"-o", out, "--"}, args)...)
	cmd.Env = env
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("strace %s: %v\n%s", strings.Join(args, " "), err, output)
	}
	trace, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	calls, err := parseTrace(string(trace))
	if err != nil {
		t.Fatalf("%s: %v", out, err)
	}
	return calls
}

// removeAllowed removes from calls, side's transcript, the one call each of
// side's allowances matches.
func removeAllowed(t *testing.T, calls []tracedCall, side transcriptSide) []tracedCall {
	t.Helper()

	for _, a := range transcriptAllowances {
		if a.side != side {
			continue
		}
		found := a.matches(calls)
		if len(found) != 1 {
			t.Errorf("%s-only allowance %s matches %d calls, want 1: %s (DEVIATIONS %d)", side, a.call, len(found), a.reason, a.deviation)
			continue
		}
		calls = slices.Delete(calls, found[0], found[0]+1)
	}
	return calls
}

// requireObjectCalls fails unless calls create the object's map and load its
// program, so that a transcript that lost the load cannot pass.
func requireObjectCalls(t *testing.T, calls []tracedCall) {
	t.Helper()

	for _, want := range []callPattern{
		{cmd: "BPF_MAP_CREATE", fields: []callField{{"map_name", `"counts"`}}},
		{cmd: "BPF_PROG_LOAD", fields: []callField{{"prog_name", `"handle_open"`}}},
	} {
		if !slices.ContainsFunc(calls, want.matches) {
			t.Errorf("libbpf's transcript has no %s", want)
		}
	}
}

// compareTranscripts requires the two normalized transcripts to hold the
// same calls in the same order, and reports the first call that differs
// with the fields that differ in it.
func compareTranscripts(t *testing.T, libbpfCalls, portCalls []tracedCall) {
	t.Helper()

	for i := range max(len(libbpfCalls), len(portCalls)) {
		want, got := callAt(libbpfCalls, i), callAt(portCalls, i)
		if want.String() == got.String() {
			continue
		}
		t.Fatalf("call %d of %d differs:\nlibbpf:  %s\ngobpfgo: %s%s",
			i+1, len(libbpfCalls), want, got, fieldDiff(want, got))
	}
}

// callAt returns call i, or a call named "<none>" past the end.
func callAt(calls []tracedCall, i int) tracedCall {
	if i < len(calls) {
		return calls[i]
	}
	return tracedCall{cmd: "<none>"}
}

// fieldDiff lists the top-level fields of two calls of one command whose
// values differ, a missing field shown empty.
func fieldDiff(want, got tracedCall) string {
	if want.cmd != got.cmd {
		return ""
	}
	var b strings.Builder
	for _, f := range want.attr {
		if v, _ := got.field(f.key); v != f.value {
			fmt.Fprintf(&b, "\n  %s: libbpf %s, gobpfgo %s", f.key, f.value, v)
		}
	}
	for _, f := range got.attr {
		if _, ok := want.field(f.key); !ok {
			fmt.Fprintf(&b, "\n  %s: libbpf , gobpfgo %s", f.key, f.value)
		}
	}
	if want.size != got.size {
		fmt.Fprintf(&b, "\n  size: libbpf %s, gobpfgo %s", want.size, got.size)
	}
	if want.result != got.result {
		fmt.Fprintf(&b, "\n  result: libbpf %s, gobpfgo %s", want.result, got.result)
	}
	return b.String()
}

// TestTranscriptAllowanceAfter checks that an allowance with an after
// pattern matches its call only right after a call of that pattern, so the
// port's BTF function probe stops matching when it moves.
func TestTranscriptAllowanceAfter(t *testing.T) {
	probe := func(name string) tracedCall {
		return tracedCall{cmd: "BPF_BTF_LOAD", attr: []callField{{"btf", "<" + name + ">"}}}
	}
	moved := transcriptAllowances[len(transcriptAllowances)-1]
	if moved.after == nil {
		t.Fatal("the last allowance has no after pattern")
	}
	for _, tc := range []struct {
		calls []tracedCall
		want  []int
	}{
		{[]tracedCall{probe("probe_kern_btf_float"), probe("probe_kern_btf_func")}, []int{1}},
		{[]tracedCall{probe("probe_kern_btf_func"), probe("probe_kern_btf_float")}, nil},
		{[]tracedCall{probe("probe_kern_btf_func"), probe("probe_kern_btf_decl_tag")}, nil},
	} {
		if got := moved.matches(tc.calls); !slices.Equal(got, tc.want) {
			t.Errorf("%v: matches %v, want %v", tc.calls, got, tc.want)
		}
	}
}
