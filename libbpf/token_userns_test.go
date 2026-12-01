// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// tokenChildEnv, when set, makes the test binary run tokenChild instead of
// the tests: it runs as root of a new user namespace, without CAP_BPF in
// the initial one, and loads through a token from a BPF filesystem that
// TestTokenUserNamespace delegates to it.
const tokenChildEnv = "GOBPFGO_TEST_TOKEN"

// tokenChildSock is the child's end of the socket it shares with the test,
// its first extra file.
const tokenChildSock = 3

// tokenDirectResult is the errno of one kind of load the child makes with
// the sys calls, without a token and with one, 0 for success.
type tokenDirectResult struct {
	Name    string        `json:"name"`
	Without syscall.Errno `json:"without"`
	With    syscall.Errno `json:"with"`
}

// tokenObjectResult is what the child saw in one tokenObjectCase: why it
// could not run, if it could not, the errno of the open and of the load, 0
// for success, whether the object had a token and loaded its map, program
// and BTF, whether BpfProgramClone loaded the program again after the load,
// whether the object's own feature results held the BTF function feature as
// supported after the load, which the prepare's BTF sanitizer asks for, and
// the process's answer without a token, and whether the token descriptor
// was open before the close and closed after it.
type tokenObjectResult struct {
	Name           string        `json:"name"`
	Setup          string        `json:"setup"`
	OpenErrno      syscall.Errno `json:"open_errno"`
	LoadErrno      syscall.Errno `json:"load_errno"`
	HasToken       bool          `json:"has_token"`
	MapLoaded      bool          `json:"map_loaded"`
	ProgLoaded     bool          `json:"prog_loaded"`
	BTFLoaded      bool          `json:"btf_loaded"`
	Cloned         bool          `json:"cloned"`
	ObjectBtfFunc  bool          `json:"object_btf_func"`
	ProcessBtfFunc bool          `json:"process_btf_func"`
	TokenOpen      bool          `json:"token_open"`
	TokenClosed    bool          `json:"token_closed"`
}

// tokenFreplaceResult is what the child saw loading freplace.bpf.o's
// replace_xdp to replace xdp.bpf.o's xdp_pass: the errno of the target's
// load, of the extension's load, whose attach BTF id the prepare looks up
// in the target program's BTF, and of its attach, which looks it up again,
// all with the token, and of the extension's load without one, 0 for
// success.
type tokenFreplaceResult struct {
	TargetErrno       syscall.Errno `json:"target_errno"`
	LoadErrno         syscall.Errno `json:"load_errno"`
	AttachErrno       syscall.Errno `json:"attach_errno"`
	WithoutTokenErrno syscall.Errno `json:"without_token_errno"`
}

// tokenChildReport is what tokenChild prints: why it could not run, when
// the kernel refused the delegated BPF filesystem, and otherwise the
// results of its direct loads, its object cases and its extension.
type tokenChildReport struct {
	Setup    string              `json:"setup"`
	Direct   []tokenDirectResult `json:"direct"`
	Objects  []tokenObjectResult `json:"objects"`
	Freplace tokenFreplaceResult `json:"freplace"`
}

// TestTokenUserNamespace loads through a BPF token where only a token
// allows it. The test binary runs again as root of a new user and mount
// namespace, so it has no CAP_BPF or CAP_PERFMON in the initial one; that
// child opens a BPF filesystem context, which belongs to its namespace, the
// test delegates every command, map, program and attach type on it, which
// needs CAP_SYS_ADMIN in the initial namespace, and mounts it, and the
// child gets the mount back.
//
// The child's own map, BTF and kprobe program loads are refused with EPERM
// without the token and succeed with it. The object loads its map, BTF and
// program, and map_in_map.bpf.o its inner maps too, and clones the program,
// with the token from the mount as BpfTokenPath, from
// LIBBPF_BPF_TOKEN_PATH, and by default from /sys/fs/bpf once the child
// moves the mount there, and its own feature results hold the BTF function
// feature, probed with the token, while the process's answer without it is
// no. An empty BpfTokenPath turns the token off and the load fails with
// EPERM. A prepare that fails after the token keeps the token open until
// BpfObjectClose, which closes it, as every case checks. An extension loads
// and attaches with the token, which the lookup of its target's BTF needs,
// and fails with EPERM without it. The inner maps case is skipped while
// kernel.unprivileged_bpf_disabled is 0, which lets the inner array maps be
// created without a token. It needs root and Linux 6.9, and skips, with the
// kernel's reason, when the user namespace or the delegated mount cannot be
// made.
func TestTokenUserNamespace(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if getKernelVersion() < tokenKernel {
		t.Skip("BPF tokens need Linux 6.9")
	}
	report := runTokenChild(t)
	if report.Setup != "" {
		t.Skip(report.Setup)
	}

	for _, d := range report.Direct {
		if d.Without != unix.EPERM || d.With != 0 {
			t.Errorf("%s: %v without the token and %v with it, want EPERM and success", d.Name, d.Without, d.With)
		}
	}
	if len(report.Direct) != 3 {
		t.Errorf("%d direct loads, want 3", len(report.Direct))
	}
	if want := (tokenFreplaceResult{WithoutTokenErrno: unix.EPERM}); report.Freplace != want {
		t.Errorf("extension: got %+v, want %+v", report.Freplace, want)
	}
	unprivilegedMaps := unprivilegedBPFEnabled(t)
	want := map[string]tokenObjectResult{
		"option":         loadedWithToken("option"),
		"inner maps":     loadedWithToken("inner maps"),
		"environment":    loadedWithToken("environment"),
		"prevented":      {Name: "prevented", LoadErrno: unix.EPERM},
		"failed prepare": {Name: "failed prepare", LoadErrno: unix.EINVAL, HasToken: true, ObjectBtfFunc: true, TokenOpen: true, TokenClosed: true},
		"default":        loadedWithToken("default"),
	}
	for _, got := range report.Objects {
		t.Run(got.Name, func(t *testing.T) {
			if got.Setup != "" {
				t.Skip(got.Setup)
			}
			if got.Name == "inner maps" && unprivilegedMaps {
				t.Skip("kernel.unprivileged_bpf_disabled is 0, so the inner array maps need no token")
			}
			if w := want[got.Name]; got != w {
				t.Errorf("got  %+v\nwant %+v", got, w)
			}
		})
		delete(want, got.Name)
	}
	for name := range want {
		t.Errorf("the child did not run case %s", name)
	}
}

// loadedWithToken is the result of a case whose load succeeds with a token.
// The process's answer for the BTF function feature, without a token, is
// always no in the child.
func loadedWithToken(name string) tokenObjectResult {
	return tokenObjectResult{
		Name: name, HasToken: true, MapLoaded: true, ProgLoaded: true, BTFLoaded: true, Cloned: true,
		ObjectBtfFunc: true, TokenOpen: true, TokenClosed: true,
	}
}

// unprivilegedBPFEnabled reports whether kernel.unprivileged_bpf_disabled
// is 0, so a process without CAP_BPF may create array and hash maps.
func unprivilegedBPFEnabled(t *testing.T) bool {
	t.Helper()

	data, err := os.ReadFile("/proc/sys/kernel/unprivileged_bpf_disabled")
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(data)) == "0"
}

// runTokenChild starts the child in a new user and mount namespace, mounts
// the BPF filesystem context it sends with every delegation, sends the
// mount back and returns the child's report. A refused namespace or mount
// is reported in Setup.
func runTokenChild(t *testing.T) tokenChildReport {
	t.Helper()

	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	sock := fds[0]
	defer unix.Close(sock)
	childEnd := os.NewFile(uintptr(fds[1]), "token-child")
	if err := unix.SetsockoptTimeval(sock, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 30}); err != nil {
		t.Fatal(err)
	}

	cmd := tokenChildCommand(t, childEnd)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err = cmd.Start()
	childEnd.Close()
	if err != nil {
		return tokenChildReport{Setup: fmt.Sprintf("cannot start a process in a new user and mount namespace: %v", err)}
	}

	if err := serveTokenChild(sock); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		t.Fatalf("token child: %v: %s", err, stderr.Bytes())
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("token child: %v: %s", err, stderr.Bytes())
	}
	var report tokenChildReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("token child printed %q: %v", stdout.Bytes(), err)
	}
	return report
}

// tokenChildCommand returns the command that runs the test binary as the
// token child, root of a new user namespace that maps it to root and of a
// new mount namespace, with sock as its first extra file and without
// LIBBPF_BPF_TOKEN_PATH.
func tokenChildCommand(t *testing.T, sock *os.File) *exec.Cmd {
	t.Helper()

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self)
	cmd.Env = append(slices.DeleteFunc(os.Environ(), func(kv string) bool {
		return strings.HasPrefix(kv, tokenPathEnv+"=")
	}), tokenChildEnv+"=1")
	cmd.ExtraFiles = []*os.File{sock}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: 0, Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: 0, Size: 1}},
	}
	return cmd
}

// serveTokenChild receives the child's BPF filesystem context, delegates
// everything on it and mounts it, and sends the mount back, or the reason
// the kernel refused it. A context the child could not open ends the
// exchange; the child reports why.
func serveTokenChild(sock int) error {
	fsFD, msg, err := recvFD(sock)
	if err != nil || msg != "" {
		return err
	}
	defer unix.Close(fsFD)

	mntFD, err := delegateBPFFS(fsFD)
	if err != nil {
		return sendFD(sock, -1, fmt.Sprintf("the kernel refuses a delegated BPF filesystem: %v", err))
	}
	defer unix.Close(mntFD)
	return sendFD(sock, mntFD, "")
}

// delegateBPFFS delegates every command, map, program and attach type on
// the BPF filesystem context fsFD, creates the filesystem and returns a
// detached mount of it.
func delegateBPFFS(fsFD int) (int, error) {
	for _, opt := range []string{"delegate_cmds", "delegate_maps", "delegate_progs", "delegate_attachs"} {
		if err := unix.FsconfigSetString(fsFD, opt, "any"); err != nil {
			return -1, fmt.Errorf("%s=any: %w", opt, err)
		}
	}
	if err := unix.FsconfigCreate(fsFD); err != nil {
		return -1, fmt.Errorf("create: %w", err)
	}
	mntFD, err := unix.Fsmount(fsFD, unix.FSMOUNT_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("fsmount: %w", err)
	}
	return mntFD, nil
}

// sendFD sends msg on sock, with fd attached unless it is negative.
func sendFD(sock, fd int, msg string) error {
	var rights []byte
	if fd >= 0 {
		rights = unix.UnixRights(fd)
	}
	return unix.Sendmsg(sock, []byte(msg+"\x00"), rights, nil, 0)
}

// recvFD receives a message sendFD sent on sock and returns its descriptor,
// -1 without one, and its text.
func recvFD(sock int) (int, string, error) {
	buf := make([]byte, 512)
	oob := make([]byte, unix.CmsgSpace(4))
	n, oobn, _, _, err := unix.Recvmsg(sock, buf, oob, unix.MSG_CMSG_CLOEXEC)
	if err != nil {
		return -1, "", err
	}
	if n == 0 {
		return -1, "", errors.New("the other side closed the socket")
	}
	msg := strings.TrimSuffix(string(buf[:n]), "\x00")
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil || len(msgs) == 0 {
		return -1, msg, err
	}
	fds, err := unix.ParseUnixRights(&msgs[0])
	if err != nil || len(fds) != 1 {
		return -1, msg, fmt.Errorf("want one descriptor, got %d: %v", len(fds), err)
	}
	return fds[0], msg, nil
}

// tokenChild runs the child's side of TestTokenUserNamespace and prints its
// tokenChildReport. It returns the exit status.
func tokenChild() int {
	report, err := runTokenChildCases(tokenChildSock)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if err := json.NewEncoder(os.Stdout).Encode(report); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

// runTokenChildCases opens a BPF filesystem context in the child's user
// namespace, sends it to the test, gets the delegated mount back and runs
// the direct loads and the object cases against it.
func runTokenChildCases(sock int) (tokenChildReport, error) {
	fsFD, err := unix.Fsopen("bpf", unix.FSOPEN_CLOEXEC)
	if err != nil {
		reason := fmt.Sprintf("the kernel refuses a BPF filesystem in a user namespace: fsopen: %v", err)
		return tokenChildReport{Setup: reason}, sendFD(sock, -1, reason)
	}
	err = sendFD(sock, fsFD, "")
	unix.Close(fsFD)
	if err != nil {
		return tokenChildReport{}, err
	}
	mntFD, msg, err := recvFD(sock)
	if err != nil || msg != "" {
		return tokenChildReport{Setup: msg}, err
	}

	path := fmt.Sprintf("/proc/self/fd/%d", mntFD)
	direct, err := directTokenLoads(path)
	if err != nil {
		return tokenChildReport{}, err
	}
	report := tokenChildReport{Direct: direct, Freplace: tokenFreplace(path)}
	for _, c := range tokenObjectCases(path, mntFD) {
		report.Objects = append(report.Objects, c.run())
	}
	return report, nil
}

// tokenFreplace loads xdp.bpf.o with the token from the BPF filesystem at
// path, then freplace.bpf.o with it and without it, replacing xdp_pass,
// and attaches the one loaded with the token, as tokenFreplaceResult
// describes. The extension gets its target as an attach program alone, so
// the prepare, which holds the token, looks up the function's BTF id.
func tokenFreplace(path string) tokenFreplaceResult {
	var r tokenFreplaceResult
	target, err := openTokenLoad("../testdata/progs/xdp.bpf.o", &path, nil)
	r.TargetErrno = errnoOf(err)
	if err != nil {
		return r
	}
	defer BpfObjectClose(target)
	targetFD := BpfProgramFD(BpfObjectFindProgramByName(target, "xdp_pass"))

	setTarget := func(obj *BpfObject) error {
		return BpfProgramSetAttachTarget(BpfObjectFindProgramByName(obj, "replace_xdp"), targetFD, "")
	}
	without, err := openTokenLoad("../testdata/progs/freplace.bpf.o", strPtr(""), setTarget)
	r.WithoutTokenErrno = errnoOf(err)
	BpfObjectClose(without)

	ext, err := openTokenLoad("../testdata/progs/freplace.bpf.o", &path, setTarget)
	r.LoadErrno = errnoOf(err)
	if err != nil {
		return r
	}
	defer BpfObjectClose(ext)
	link, err := BpfProgramAttachFreplace(BpfObjectFindProgramByName(ext, "replace_xdp"), targetFD, "xdp_pass")
	r.AttachErrno = errnoOf(err)
	if err == nil {
		BpfLinkDestroy(link)
	}
	return r
}

// openTokenLoad opens object with path as BpfTokenPath, runs setup on it,
// if any, and loads it. On failure the object is closed and nil.
func openTokenLoad(object string, path *string, setup func(*BpfObject) error) (*BpfObject, error) {
	opts := NewBpfObjectOpenOpts()
	opts.BpfTokenPath = path
	obj, err := BpfObjectOpenFile(object, opts)
	if err != nil {
		return nil, err
	}
	if setup != nil {
		err = setup(obj)
	}
	if err == nil {
		err = BpfObjectLoad(obj)
	}
	if err != nil {
		BpfObjectClose(obj)
		return nil, err
	}
	return obj, nil
}

// directTokenLoads creates a token from the BPF filesystem at path and makes
// each kind of load an object makes, an LRU hash map, a BTF and a kprobe
// program, which all need CAP_BPF or CAP_PERFMON in the initial user
// namespace, once without the token and once with it.
func directTokenLoads(path string) ([]tokenDirectResult, error) {
	dirFD, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	tokenFD, err := sys.TokenCreate(dirFD, 0)
	unix.Close(dirFD)
	if err != nil {
		return nil, fmt.Errorf("BPF_TOKEN_CREATE from %s: %w", path, err)
	}
	defer unix.Close(tokenFD)

	var results []tokenDirectResult
	for _, l := range []struct {
		name string
		load func(tokenFD int) (int, error)
	}{
		{"LRU hash map", createLRUHash},
		{"BTF", loadIntBTF},
		{"kprobe program", loadKprobeProg},
	} {
		results = append(results, tokenDirectResult{Name: l.name, Without: loadErrno(l.load, 0), With: loadErrno(l.load, tokenFD)})
	}
	return results, nil
}

// loadErrno runs load with tokenFD, closes what it created and returns its
// errno, 0 for success.
func loadErrno(load func(tokenFD int) (int, error), tokenFD int) syscall.Errno {
	fd, err := load(tokenFD)
	if err != nil {
		return errnoFromError(err)
	}
	unix.Close(fd)
	return 0
}

// createLRUHash creates a one-entry LRU hash map, a type that needs CAP_BPF
// whatever unprivileged_bpf_disabled says, with the token tokenFD.
func createLRUHash(tokenFD int) (int, error) {
	attr := &sys.MapCreateAttr{MapType: uint32(BPF_MAP_TYPE_LRU_HASH), KeySize: 4, ValueSize: 4, MaxEntries: 1}
	setMapToken(attr, tokenFD)
	return sys.MapCreate(attr, nil)
}

// loadIntBTF loads a BTF with one int type with the token tokenFD.
func loadIntBTF(tokenFD int) (int, error) {
	return sys.BtfLoad(rawBTF([]uint32{1, btfTypeInfo(btf.KindInt, 0), 4, 1<<24 | 32}, "\x00int\x00"), nil, 0, tokenFD)
}

// loadKprobeProg loads a two-instruction kprobe program, which needs
// CAP_PERFMON, with the token tokenFD.
func loadKprobeProg(tokenFD int) (int, error) {
	attr := &sys.ProgLoadAttr{ProgType: uint32(BPF_PROG_TYPE_KPROBE), InsnCnt: 2}
	setProgToken(attr, tokenFD)
	return sys.ProgLoad(attr, probeProgInsns(), []byte("GPL\x00"), nil, nil, nil, nil)
}

// tokenObjectCase is one open and load in the child: of the object file
// object, tokenObject when it is empty, whose map mapName and program
// progName, counts and handle_open by default, must load, with path as
// BpfTokenPath and env as LIBBPF_BPF_TOKEN_PATH, nil for unset, after
// setup, if any, and with the map made invalid when failMap is set, so the
// prepare fails after the token.
type tokenObjectCase struct {
	name     string
	object   string
	mapName  string
	progName string
	path     *string
	env      *string
	failMap  bool
	setup    func() error
}

// tokenObjectCases are the child's object cases on the delegated mount at
// path, open as mntFD. The inner maps case loads map_in_map.bpf.o, whose
// inner maps have no object of their own and take the outer map's token.
// The default case moves the mount over /sys/fs/bpf in the child's mount
// namespace, so it runs last.
func tokenObjectCases(path string, mntFD int) []tokenObjectCase {
	return []tokenObjectCase{
		{name: "option", path: &path},
		{name: "inner maps", object: "../testdata/progs/map_in_map.bpf.o", mapName: "outer_array", progName: "read_inner", path: &path},
		{name: "environment", env: &path},
		{name: "prevented", path: strPtr("")},
		{name: "failed prepare", path: &path, failMap: true},
		{name: "default", setup: func() error {
			err := unix.MoveMount(mntFD, "", unix.AT_FDCWD, bpfFSDefaultPath, unix.MOVE_MOUNT_F_EMPTY_PATH)
			if err != nil {
				return fmt.Errorf("move_mount to %s: %w", bpfFSDefaultPath, err)
			}
			return nil
		}},
	}
}

// run opens and loads the object as c says and reports what it saw.
func (c tokenObjectCase) run() tokenObjectResult {
	object, mapName, progName := cmp.Or(c.object, tokenObject), cmp.Or(c.mapName, "counts"), cmp.Or(c.progName, "handle_open")
	r := tokenObjectResult{Name: c.name}
	if c.setup != nil {
		if err := c.setup(); err != nil {
			r.Setup = err.Error()
			return r
		}
	}
	if c.env != nil {
		os.Setenv(tokenPathEnv, *c.env)
		defer os.Unsetenv(tokenPathEnv)
	}
	opts := NewBpfObjectOpenOpts()
	opts.BpfTokenPath = c.path
	obj, err := BpfObjectOpenFile(object, opts)
	if err != nil {
		r.OpenErrno = errnoFromError(err)
		return r
	}
	m := BpfObjectFindMapByName(obj, mapName)
	if c.failMap {
		BpfMapSetMaxEntries(m, 0)
	}
	r.LoadErrno = errnoOf(BpfObjectLoad(obj))

	tokenFD := BpfObjectTokenFD(obj)
	r.HasToken = tokenFD >= 0
	prog := BpfObjectFindProgramByName(obj, progName)
	r.MapLoaded = BpfMapFD(m) >= 0
	r.ProgLoaded = BpfProgramFD(prog) >= 0
	if r.LoadErrno == 0 {
		if fd, err := BpfProgramClone(prog, nil); err == nil {
			r.Cloned = true
			unix.Close(fd)
		}
	}
	r.BTFLoaded = obj.btfFD >= 0
	r.ObjectBtfFunc = cachedFeature(obj, &featBtfFunc)
	r.ProcessBtfFunc = featBtfFunc.supported()
	r.TokenOpen = r.HasToken && fdIsOpen(tokenFD)
	BpfObjectClose(obj)
	r.TokenClosed = r.HasToken && !fdIsOpen(tokenFD)
	return r
}

// cachedFeature reports whether obj's own feature results hold f as
// supported, without probing it.
func cachedFeature(obj *BpfObject, f *kernelFeature) bool {
	if obj.featCache == nil {
		return false
	}
	obj.featCache.mu.Lock()
	defer obj.featCache.mu.Unlock()
	r := obj.featCache.res[f]
	return r != nil && r.ok
}

// fdIsOpen reports whether fd is an open descriptor.
func fdIsOpen(fd int) bool {
	_, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	return err == nil
}
