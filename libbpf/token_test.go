// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// tokenObject is the object the token tests open and load: one array map,
// one kprobe program and BTF, each of which a process without CAP_BPF and
// CAP_PERFMON needs a token for.
const tokenObject = "../testdata/progs/kprobe.bpf.o"

// strPtr returns a pointer to a copy of s.
func strPtr(s string) *string {
	return &s
}

// unsetTokenEnv clears LIBBPF_BPF_TOKEN_PATH for the test and restores it
// afterwards.
func unsetTokenEnv(t *testing.T) {
	t.Helper()

	t.Setenv(tokenPathEnv, "")
	os.Unsetenv(tokenPathEnv)
}

// openTokenObject opens tokenObject with the token path option path, nil for
// none, and closes it when the test ends.
func openTokenObject(t *testing.T, path *string) *BpfObject {
	t.Helper()

	opts := NewBpfObjectOpenOpts()
	opts.BpfTokenPath = path
	obj, err := BpfObjectOpenFile(tokenObject, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { BpfObjectClose(obj) })
	return obj
}

// TestOpenTokenPath checks where the open takes the token path from: the
// option when it is set, even to an empty string, or else the environment
// variable when it is set, even to an empty string, or else nowhere. The
// object keeps a copy.
func TestOpenTokenPath(t *testing.T) {
	for _, tc := range []struct {
		name   string
		option *string
		env    *string
		want   *string
	}{
		{name: "neither"},
		{name: "option", option: strPtr("/opt/bpffs"), want: strPtr("/opt/bpffs")},
		{name: "empty option", option: strPtr(""), want: strPtr("")},
		{name: "environment", env: strPtr("/env/bpffs"), want: strPtr("/env/bpffs")},
		{name: "empty environment", env: strPtr(""), want: strPtr("")},
		{name: "option over environment", option: strPtr("/opt/bpffs"), env: strPtr("/env/bpffs"), want: strPtr("/opt/bpffs")},
		{name: "empty option over environment", option: strPtr(""), env: strPtr("/env/bpffs"), want: strPtr("")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			unsetTokenEnv(t)
			if tc.env != nil {
				t.Setenv(tokenPathEnv, *tc.env)
			}
			obj := openTokenObject(t, tc.option)
			if tc.option != nil {
				*tc.option = "changed"
			}
			if got := obj.tokenPath; (got == nil) != (tc.want == nil) || got != nil && *got != *tc.want {
				t.Errorf("token path = %s, want %s", showPath(got), showPath(tc.want))
			}
		})
	}
}

// showPath renders a token path for a test message.
func showPath(p *string) string {
	if p == nil {
		return "nil"
	}
	return fmt.Sprintf("%q", *p)
}

// TestOpenTokenPathTooLong checks that a token path of PATH_MAX bytes or
// more, from the option or from the environment, fails the open with
// ENAMETOOLONG before the object is read, and that one byte less opens.
func TestOpenTokenPathTooLong(t *testing.T) {
	long := "/" + strings.Repeat("a", unix.PathMax-1)
	for _, tc := range []struct {
		name   string
		option *string
		env    *string
	}{
		{name: "option", option: &long},
		{name: "environment", env: &long},
	} {
		t.Run(tc.name, func(t *testing.T) {
			unsetTokenEnv(t)
			if tc.env != nil {
				t.Setenv(tokenPathEnv, *tc.env)
			}
			opts := NewBpfObjectOpenOpts()
			opts.BpfTokenPath = tc.option
			_, err := BpfObjectOpenFile(filepath.Join(t.TempDir(), "missing.bpf.o"), opts)
			requireErrno(t, err, unix.ENAMETOOLONG)
			_, err = BpfObjectOpenMem([]byte{0}, opts)
			requireErrno(t, err, unix.ENAMETOOLONG)
		})
	}

	unsetTokenEnv(t)
	openTokenObject(t, strPtr(long[:unix.PathMax-1]))
}

// TestOpenTokenPathAfterOptionChecks checks libbpf's order: an options value
// of the wrong size or with a log size but no buffer is EINVAL even when
// the token path is too long as well.
func TestOpenTokenPathAfterOptionChecks(t *testing.T) {
	unsetTokenEnv(t)
	long := strings.Repeat("a", unix.PathMax)

	opts := &BpfObjectOpenOpts{Sz: 1, BpfTokenPath: &long}
	_, err := BpfObjectOpenFile(tokenObject, opts)
	requireErrno(t, err, unix.EINVAL)

	opts = NewBpfObjectOpenOpts()
	opts.BpfTokenPath = &long
	opts.KernelLogSize = 1
	_, err = BpfObjectOpenFile(tokenObject, opts)
	requireErrno(t, err, unix.EINVAL)
}

// requireErrno fails the test unless err is an *Error with errno.
func requireErrno(t *testing.T, err error, errno unix.Errno) *Error {
	t.Helper()

	var e *Error
	if !errors.As(err, &e) || e.Errno != errno {
		t.Fatalf("error = %v, want %v", err, errno)
	}
	return e
}

// fdsOpenOn returns how many of the process's descriptors are open on path.
func fdsOpenOn(t *testing.T, path string) int {
	t.Helper()

	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range entries {
		if target, err := os.Readlink(filepath.Join("/proc/self/fd", e.Name())); err == nil && target == path {
			n++
		}
	}
	return n
}

// TestPrepareTokenMandatory checks that a token path the caller set fails
// the prepare when it cannot be opened as a directory or the kernel derives
// no token from it, with the errno and libbpf's message, before any other
// bpf() call, so it needs no privileges. The object has no token afterwards,
// it is left as a failed prepare leaves it, and no descriptor stays open on
// the path.
func TestPrepareTokenMandatory(t *testing.T) {
	unsetTokenEnv(t)
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing")
	createErrno := kernelTokenErrno(t, dir)

	for _, tc := range []struct {
		name  string
		path  string
		errno unix.Errno
		log   string
	}{
		{"missing", missing, unix.ENOENT, fmt.Sprintf("object 'kprobe': failed (-ENOENT) to open BPF FS mount at '%s'", missing)},
		{"not a directory", file, unix.ENOTDIR, fmt.Sprintf("object 'kprobe': failed (-ENOTDIR) to open BPF FS mount at '%s'", file)},
		{"not a BPF filesystem", dir, createErrno, fmt.Sprintf("object 'kprobe': failed (%d) to create BPF token from '%s'", -int(createErrno), dir)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			obj := openTokenObject(t, strPtr(tc.path))
			e := requireErrno(t, BpfObjectPrepare(obj), tc.errno)
			if e.Op != "bpf_object__prepare" || e.Log != tc.log {
				t.Errorf("error op %q log %q, want bpf_object__prepare and %q", e.Op, e.Log, tc.log)
			}
			if n := fdsOpenOn(t, tc.path); n != 0 {
				t.Errorf("%d descriptors still open on %s", n, tc.path)
			}
			if fd := BpfObjectTokenFD(obj); fd != -1 {
				t.Errorf("token fd = %d, want -1", fd)
			}
			requireErrno(t, BpfObjectLoad(obj), unix.EINVAL)
		})
	}
}

// TestLoadTokenMandatoryOp checks that BpfObjectLoad, which prepares the
// object itself, reports a failed token with its own op.
func TestLoadTokenMandatoryOp(t *testing.T) {
	unsetTokenEnv(t)
	obj := openTokenObject(t, strPtr(filepath.Join(t.TempDir(), "missing")))
	if e := requireErrno(t, BpfObjectLoad(obj), unix.ENOENT); e.Op != "bpf_object__load" {
		t.Errorf("error op %q, want bpf_object__load", e.Op)
	}
}

// TestPrepareTokenFromEnvironment checks that a path from
// LIBBPF_BPF_TOKEN_PATH is as mandatory as the option's.
func TestPrepareTokenFromEnvironment(t *testing.T) {
	unsetTokenEnv(t)
	missing := filepath.Join(t.TempDir(), "missing")
	t.Setenv(tokenPathEnv, missing)

	obj, err := BpfObjectOpenFile(tokenObject, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer BpfObjectClose(obj)
	e := requireErrno(t, BpfObjectPrepare(obj), unix.ENOENT)
	if want := fmt.Sprintf("object 'kprobe': failed (-ENOENT) to open BPF FS mount at '%s'", missing); e.Log != want {
		t.Errorf("log %q, want %q", e.Log, want)
	}
}

// kernelTokenErrno returns the errno the kernel refuses a token from the
// directory dir with, for this process.
func kernelTokenErrno(t *testing.T, dir string) unix.Errno {
	t.Helper()

	dirFD, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(dirFD)
	tokenFD, err := sys.TokenCreate(dirFD, 0)
	if err == nil {
		unix.Close(tokenFD)
		t.Fatalf("the kernel derived a token from %s", dir)
	}
	return errnoFromError(err)
}

// TestBpfObjectTokenFDWithout checks that an object without a token, and a
// nil one, report -1, and that close leaves an object without one.
func TestBpfObjectTokenFDWithout(t *testing.T) {
	unsetTokenEnv(t)
	if fd := BpfObjectTokenFD(nil); fd != -1 {
		t.Errorf("nil object: token fd = %d, want -1", fd)
	}
	obj := openTokenObject(t, nil)
	if fd := BpfObjectTokenFD(obj); fd != -1 {
		t.Errorf("open object: token fd = %d, want -1", fd)
	}
	BpfObjectClose(obj)
	if fd := BpfObjectTokenFD(obj); fd != -1 {
		t.Errorf("closed object: token fd = %d, want -1", fd)
	}
}

// TestCloseToken checks that BpfObjectClose closes the token and drops the
// results probed with it, so nothing sends its number again. The token is a
// stand-in, the write end of a pipe, whose read end then sees the end of
// the file, which a reused descriptor number cannot fake.
func TestCloseToken(t *testing.T) {
	unsetTokenEnv(t)
	obj := openTokenObject(t, nil)
	var pipe [2]int
	if err := unix.Pipe2(pipe[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pipe[0])
	obj.tokenFD = pipe[1]
	obj.featCache = newFeatureCache(pipe[1])
	if got := BpfObjectTokenFD(obj); got != pipe[1] {
		t.Fatalf("token fd = %d, want %d", got, pipe[1])
	}

	BpfObjectClose(obj)
	if n, err := unix.Read(pipe[0], make([]byte, 1)); n != 0 || err != nil {
		t.Errorf("read after the close = %d, %v, want the end of the file", n, err)
	}
	if obj.featCache != nil || BpfObjectTokenFD(obj) != -1 {
		t.Errorf("closed object keeps token %d and cache %v", obj.tokenFD, obj.featCache)
	}
	BpfObjectClose(obj)
}

// TestPrepareTokenIdempotent checks that an object that already holds a
// token keeps it: prepareToken returns without deriving another, so a
// caller such as BpfProgramSetAttachTarget can ask for one before the
// prepare and the prepare later does not replace it. An empty path with no
// token derives nothing either, on every call.
func TestPrepareTokenIdempotent(t *testing.T) {
	unsetTokenEnv(t)

	obj := &BpfObject{name: "kprobe", btfFD: -1}
	obj.tokenFD = 42
	if err := prepareToken(obj); err != nil {
		t.Fatalf("prepareToken with a token: %v", err)
	}
	if obj.tokenFD != 42 || obj.featCache != nil {
		t.Errorf("token fd = %d cache %v, want 42 and no new cache", obj.tokenFD, obj.featCache)
	}

	prevented := &BpfObject{name: "kprobe", btfFD: -1, tokenPath: strPtr("")}
	for i := range 2 {
		if err := prepareToken(prevented); err != nil {
			t.Fatalf("prepare %d with an empty path: %v", i, err)
		}
	}
	if prevented.tokenFD != 0 {
		t.Errorf("token fd = %d, want 0", prevented.tokenFD)
	}
}

// countingFeature returns a feature whose probe records the token of each
// call in calls and reports supported when the token is not 0.
func countingFeature(calls *[]int) *kernelFeature {
	return &kernelFeature{desc: "counting", probe: func(tokenFD int) (bool, error) {
		*calls = append(*calls, tokenFD)
		return tokenFD != 0, nil
	}}
}

// TestFeatureCache checks that an object with a token probes each feature
// once with its token, apart from the process-wide result, which is probed
// once without one, and that an object without a token, or none, uses the
// process-wide result.
func TestFeatureCache(t *testing.T) {
	var calls []int
	feat := countingFeature(&calls)
	withToken := &BpfObject{tokenFD: 42, featCache: newFeatureCache(42)}
	without := &BpfObject{}

	for range 2 {
		if !kernelSupports(withToken, feat) {
			t.Error("object with a token: feature missing")
		}
		if kernelSupports(without, feat) || kernelSupports(nil, feat) {
			t.Error("process-wide: feature supported")
		}
	}
	if want := []int{42, 0}; fmt.Sprint(calls) != fmt.Sprint(want) {
		t.Errorf("probes ran with tokens %v, want %v", calls, want)
	}
	if !featureFn(withToken, feat)() {
		t.Error("featureFn: feature missing")
	}
}

// TestFeatureCacheNested checks that a probe may ask the same cache for
// another feature without a deadlock, since the lock covers only the
// lookup.
func TestFeatureCacheNested(t *testing.T) {
	var calls []int
	inner := countingFeature(&calls)
	cache := newFeatureCache(7)
	outer := &kernelFeature{desc: "outer", probe: func(int) (bool, error) {
		return cache.supported(inner), nil
	}}
	if !cache.supported(outer) || !cache.supported(inner) {
		t.Error("nested feature missing")
	}
	if want := []int{7}; fmt.Sprint(calls) != fmt.Sprint(want) {
		t.Errorf("inner probe ran with tokens %v, want %v", calls, want)
	}
}

// TestFeatureCacheConcurrent checks that goroutines asking an object's
// cache for one feature at once run its probe once, and all get its answer.
// The probe returns only after every caller has started its call, so the
// callers overlap the probe.
func TestFeatureCacheConcurrent(t *testing.T) {
	const callers = 8
	var probes, started atomic.Int32
	feat := &kernelFeature{desc: "slow", probe: func(tokenFD int) (bool, error) {
		probes.Add(1)
		for started.Load() < callers {
			runtime.Gosched()
		}
		return tokenFD == 5, nil
	}}
	cache := newFeatureCache(5)

	results := make(chan bool, callers)
	for range callers {
		go func() {
			started.Add(1)
			results <- cache.supported(feat)
		}()
	}
	for range callers {
		if !<-results {
			t.Error("a caller saw the feature missing")
		}
	}
	if n := probes.Load(); n != 1 {
		t.Errorf("the probe ran %d times, want 1", n)
	}
}

// TestTokenAttrs checks that a token goes into the map and program
// attributes with BPF_F_TOKEN_FD added to the flags they already have, and
// that none leaves them as they are.
func TestTokenAttrs(t *testing.T) {
	prog := &sys.ProgLoadAttr{ProgFlags: BPF_F_SLEEPABLE}
	setProgToken(prog, 0)
	if prog.ProgTokenFD != 0 || prog.ProgFlags != BPF_F_SLEEPABLE {
		t.Errorf("no token: prog token %d flags %#x", prog.ProgTokenFD, prog.ProgFlags)
	}
	setProgToken(prog, 9)
	if prog.ProgTokenFD != 9 || prog.ProgFlags != BPF_F_SLEEPABLE|BPF_F_TOKEN_FD {
		t.Errorf("token: prog token %d flags %#x", prog.ProgTokenFD, prog.ProgFlags)
	}

	m := &BpfMap{mapType: BPF_MAP_TYPE_ARRAY, mapFlags: unix.BPF_F_RDONLY_PROG}
	attr := newMapCreateAttr(m, -1, 11)
	if attr.MapTokenFD != 11 || attr.MapFlags != unix.BPF_F_RDONLY_PROG|BPF_F_TOKEN_FD {
		t.Errorf("map token %d flags %#x", attr.MapTokenFD, attr.MapFlags)
	}
	if attr := newMapCreateAttr(m, -1, 0); attr.MapTokenFD != 0 || attr.MapFlags != unix.BPF_F_RDONLY_PROG {
		t.Errorf("map without token: token %d flags %#x", attr.MapTokenFD, attr.MapFlags)
	}
	if m.mapFlags != unix.BPF_F_RDONLY_PROG {
		t.Errorf("the definition's flags became %#x", m.mapFlags)
	}
}

// TestProgLoadOptsToken checks that a ProgPrepareLoadFn sees the token and
// its flag in the options and that what it leaves goes back into the
// attributes.
func TestProgLoadOptsToken(t *testing.T) {
	attr := &sys.ProgLoadAttr{}
	setProgToken(attr, 13)
	opts := progLoadOptsOf(attr, nil, 0, nil, 0)
	if opts.TokenFD != 13 || opts.ProgFlags != BPF_F_TOKEN_FD {
		t.Fatalf("options token %d flags %#x", opts.TokenFD, opts.ProgFlags)
	}
	opts.TokenFD = 14
	setProgLoadAttr(attr, opts)
	if attr.ProgTokenFD != 14 || attr.ProgFlags != BPF_F_TOKEN_FD {
		t.Errorf("attributes token %d flags %#x", attr.ProgTokenFD, attr.ProgFlags)
	}
}

// TestCloneLoadAttrToken checks the clone's token: the one in the options,
// or else the object's, each with BPF_F_TOKEN_FD, and none without either.
func TestCloneLoadAttrToken(t *testing.T) {
	for _, tc := range []struct {
		name         string
		obj, opts    int
		want         int32
		wantFlagsSet bool
	}{
		{"none", 0, 0, 0, false},
		{"object", 21, 0, 21, true},
		{"options", 0, 22, 22, true},
		{"options over object", 21, 22, 22, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			obj := &BpfObject{tokenFD: tc.obj, btfFD: -1}
			p := &BpfProgram{obj: obj, progType: BPF_PROG_TYPE_SOCKET_FILTER}
			attr, _ := cloneLoadAttr(obj, &progCode{prog: p}, &BpfProgLoadOpts{TokenFD: tc.opts})
			if attr.ProgTokenFD != tc.want || (attr.ProgFlags&BPF_F_TOKEN_FD != 0) != tc.wantFlagsSet {
				t.Errorf("token %d flags %#x, want token %d", attr.ProgTokenFD, attr.ProgFlags, tc.want)
			}
		})
	}
}
