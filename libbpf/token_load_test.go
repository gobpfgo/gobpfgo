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

	"golang.org/x/sys/unix"
)

// tokenKernel is Linux 6.9, the first kernel with BPF_TOKEN_CREATE.
const tokenKernel = 6<<16 | 9<<8

// defaultTokenErrno returns the errno the kernel refuses root in the initial
// user namespace a token from /sys/fs/bpf with: EINVAL before Linux 6.9,
// which does not know the command, and for a /sys/fs/bpf that is not a BPF
// filesystem, and EOPNOTSUPP otherwise, since the kernel derives no token
// in the initial user namespace.
func defaultTokenErrno() unix.Errno {
	if getKernelVersion() < tokenKernel {
		return unix.EINVAL
	}
	var st unix.Statfs_t
	if unix.Statfs(bpfFSDefaultPath, &st) != nil || st.Type != unix.BPF_FS_MAGIC {
		return unix.EINVAL
	}
	return unix.EOPNOTSUPP
}

// requireInitialRoot skips the test unless it runs as root in the initial
// user namespace, whose uid_map maps every id to itself: root in another
// namespace gets other refusals from BPF_TOKEN_CREATE.
func requireInitialRoot(t *testing.T) {
	t.Helper()

	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	data, err := os.ReadFile("/proc/self/uid_map")
	if err != nil || strings.Join(strings.Fields(string(data)), " ") != "0 0 4294967295" {
		t.Skipf("needs the initial user namespace, uid_map %q", data)
	}
}

// TestTokenDefaultAttempt checks, as root in the initial user namespace,
// where no kernel derives a token, that the default attempt at /sys/fs/bpf
// fails as defaultTokenErrno says, that the load goes on without a token
// and loads the object, and that the same path set as the option or in
// LIBBPF_BPF_TOKEN_PATH fails the prepare with that errno and libbpf's
// message. On a kernel before Linux 6.9 the command itself is unknown.
func TestTokenDefaultAttempt(t *testing.T) {
	requireInitialRoot(t)
	unsetTokenEnv(t)
	want := defaultTokenErrno()
	if got := kernelTokenErrno(t, bpfFSDefaultPath); got != want {
		t.Fatalf("BPF_TOKEN_CREATE from %s: %v, want %v", bpfFSDefaultPath, got, want)
	}

	obj := openTokenObject(t, nil)
	if err := BpfObjectLoad(obj); err != nil {
		t.Fatalf("load without a token: %v", err)
	}
	if fd := BpfObjectTokenFD(obj); fd != -1 {
		t.Errorf("token fd = %d after the failed default attempt, want -1", fd)
	}
	if BpfProgramFD(BpfObjectFindProgramByName(obj, "handle_open")) < 0 {
		t.Error("handle_open is not loaded")
	}

	log := fmt.Sprintf("object 'kprobe': failed (%d) to create BPF token from '%s'", -int(want), bpfFSDefaultPath)
	explicit := openTokenObject(t, strPtr(bpfFSDefaultPath))
	if e := requireErrno(t, BpfObjectPrepare(explicit), want); e.Log != log {
		t.Errorf("option: log %q, want %q", e.Log, log)
	}

	t.Setenv(tokenPathEnv, bpfFSDefaultPath)
	fromEnv := openTokenObject(t, nil)
	if e := requireErrno(t, BpfObjectPrepare(fromEnv), want); e.Log != log {
		t.Errorf("environment: log %q, want %q", e.Log, log)
	}
}

// TestTokenDefaultAttemptTrace records the bpf() calls of the transcript
// child's load under strace, as root, and checks that without a token path
// the load's first call is the default BPF_TOKEN_CREATE from a BPF
// filesystem descriptor with flags 0, refused as defaultTokenErrno says,
// that an empty LIBBPF_BPF_TOKEN_PATH makes no such call, and that no call
// of either load sends a token. It needs root in the initial user namespace
// and strace, and skips without them.
func TestTokenDefaultAttemptTrace(t *testing.T) {
	requireInitialRoot(t)
	strace, err := exec.LookPath("strace")
	if err != nil {
		t.Skip("needs strace")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := traceDir(t)
	env := slices.DeleteFunc(os.Environ(), func(kv string) bool {
		return strings.HasPrefix(kv, tokenPathEnv+"=")
	})
	env = append(env, transcriptChildEnv+"="+tokenObject, "GODEBUG=asyncpreemptoff=1")

	calls := traceLoad(t, strace, filepath.Join(dir, "default.trace"), env, self)
	requireNoTokenSent(t, "default", calls)
	first := callAt(calls, 0)
	wantFirst := tracedCall{
		cmd:    "BPF_TOKEN_CREATE",
		attr:   []callField{{"token_create", "{flags=0, bpffs_fd=<fd>}"}},
		size:   "8",
		result: "-1 " + strings.TrimPrefix(libbpfErrstr(defaultTokenErrno()), "-"),
	}
	if first.String() != wantFirst.String() || countCalls(calls, "BPF_TOKEN_CREATE") != 1 {
		t.Errorf("first call %s, %d token calls; want one, first: %s", first, countCalls(calls, "BPF_TOKEN_CREATE"), wantFirst)
	}

	calls = traceLoad(t, strace, filepath.Join(dir, "prevented.trace"), append(env, tokenPathEnv+"="), self)
	requireNoTokenSent(t, "prevented", calls)
	if n := countCalls(calls, "BPF_TOKEN_CREATE"); n != 0 {
		t.Errorf("prevented: %d token calls, want 0", n)
	}
}

// countCalls returns how many of calls are cmd.
func countCalls(calls []tracedCall, cmd string) int {
	n := 0
	for _, c := range calls {
		if c.cmd == cmd {
			n++
		}
	}
	return n
}

// requireNoTokenSent fails the test when a call of the load sends a token,
// a token field other than 0 or BPF_F_TOKEN_FD, by name or value, in a
// flags field, or when the load did not create the map and load the
// program.
func requireNoTokenSent(t *testing.T, name string, calls []tracedCall) {
	t.Helper()

	for i, c := range calls {
		for _, f := range c.attr {
			token := strings.HasSuffix(f.key, "token_fd") && f.value != "0"
			flag := strings.HasSuffix(f.key, "flags") && (strings.Contains(f.value, "BPF_F_TOKEN_FD") || strings.Contains(f.value, "0x10000"))
			if token || flag {
				t.Errorf("%s: call %d sends a token: %s", name, i+1, c)
			}
		}
	}
	for _, want := range []callPattern{
		{cmd: "BPF_MAP_CREATE", fields: []callField{{"map_name", `"counts"`}}},
		{cmd: "BPF_PROG_LOAD", fields: []callField{{"prog_name", `"handle_open"`}}},
	} {
		if !slices.ContainsFunc(calls, want.matches) {
			t.Errorf("%s: the load has no %s", name, want)
		}
	}
}
