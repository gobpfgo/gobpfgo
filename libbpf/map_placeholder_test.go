// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// placeholderTarget is what /proc/self/fd shows for a placeholder memfd.
const placeholderTarget = "/memfd:libbpf-placeholder-fd (deleted)"

// readOracleJSON decodes the oracle fixture name from testdata/oracle into
// v.
func readOracleJSON(t *testing.T, name string, v any) {
	t.Helper()

	data, err := os.ReadFile(filepath.Join("../testdata/oracle", name))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatalf("parse fixture %s: %v", name, err)
	}
}

// fdKind names what the descriptor fd refers to, as the placeholder oracle
// does: "none" for a negative descriptor, "bpf-map" for a kernel map,
// "placeholder" for a placeholder memfd, "closed" for a number that is not
// open and "other" for anything else.
func fdKind(fd int) string {
	if fd < 0 {
		return "none"
	}
	target, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(fd))
	switch {
	case err != nil:
		return "closed"
	case target == "anon_inode:bpf-map":
		return "bpf-map"
	case target == placeholderTarget:
		return "placeholder"
	}
	return "other"
}

// placeholderSet returns this process's descriptors that are placeholder
// memfds and are not in skip, which may be nil, as the placeholder oracle
// scans them.
func placeholderSet(t *testing.T, skip map[int]bool) map[int]bool {
	t.Helper()

	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatalf("read /proc/self/fd: %v", err)
	}
	set := make(map[int]bool)
	for _, entry := range entries {
		fd, err := strconv.Atoi(entry.Name())
		if err == nil && !skip[fd] && fdKind(fd) == "placeholder" {
			set[fd] = true
		}
	}
	return set
}

// fileID identifies the open file of a descriptor, so a test can tell
// whether a number still refers to the same file after it was closed and
// possibly reused.
type fileID struct {
	dev, ino uint64
}

// fdFileID returns the file fd refers to, and false when fd is not open.
func fdFileID(fd int) (fileID, bool) {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fileID{}, false
	}
	return fileID{dev: st.Dev, ino: st.Ino}, true
}

// placeholderFDs returns the descriptor of every map of obj, by map name,
// after checking that each is its own placeholder memfd from 3 up with
// close-on-exec set, and that BpfMapFD does not report it before the load.
func placeholderFDs(t *testing.T, obj *BpfObject) map[string]int {
	t.Helper()

	fds := make(map[string]int)
	seen := make(map[int]string)
	for m := BpfObjectNextMap(obj, nil); m != nil; m = BpfObjectNextMap(obj, m) {
		name := BpfMapName(m)
		if kind := fdKind(m.fd); kind != "placeholder" || m.fd < 3 {
			t.Errorf("%s: descriptor %d is %s, want a placeholder from 3 up", name, m.fd, kind)
		}
		if other, ok := seen[m.fd]; ok {
			t.Errorf("%s: descriptor %d is also %s's", name, m.fd, other)
		}
		if flags, err := unix.FcntlInt(uintptr(m.fd), unix.F_GETFD, 0); err != nil || flags&unix.FD_CLOEXEC == 0 {
			t.Errorf("%s: descriptor flags %#x, %v, want FD_CLOEXEC", name, flags, err)
		}
		if fd := BpfMapFD(m); fd != -1 {
			t.Errorf("%s: BpfMapFD %d before the load, want -1", name, fd)
		}
		seen[m.fd] = name
		fds[name] = m.fd
	}
	return fds
}

// fdFileIDs returns the file each descriptor of fds refers to.
func fdFileIDs(t *testing.T, fds map[string]int) map[string]fileID {
	t.Helper()

	ids := make(map[string]fileID)
	for name, fd := range fds {
		id, ok := fdFileID(fd)
		if !ok {
			t.Fatalf("%s: descriptor %d is not open", name, fd)
		}
		ids[name] = id
	}
	return ids
}

// checkFDsClosed fails the test unless no descriptor of fds still refers to
// the file ids records for it: the number is closed, or reused for another
// file.
func checkFDsClosed(t *testing.T, what string, fds map[string]int, ids map[string]fileID) {
	t.Helper()

	for name, fd := range fds {
		if id, ok := fdFileID(fd); ok && id == ids[name] {
			t.Errorf("%s: %s's descriptor %d is still open", what, name, fd)
		}
	}
}

// checkNotClosedAgain makes the number of one descriptor of fds, which the
// object already closed, refer to /dev/null, runs close, and fails the test
// if that closed the number again. It only takes a number that is still
// free, or that the /dev/null open itself took, so it never replaces a
// descriptor the test process uses elsewhere, and skips when there is none.
func checkNotClosedAgain(t *testing.T, fds map[string]int, close func()) {
	t.Helper()

	devNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatalf("open %s: %v", os.DevNull, err)
	}
	defer devNull.Close()

	for name, fd := range fds {
		switch {
		case int(devNull.Fd()) == fd:
		case fdKind(fd) == "closed":
			if err := unix.Dup3(int(devNull.Fd()), fd, unix.O_CLOEXEC); err != nil {
				t.Fatalf("dup3 onto %s's old descriptor %d: %v", name, fd, err)
			}
			defer unix.Close(fd)
		default:
			continue
		}
		close()
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err != nil {
			t.Errorf("%s's old descriptor %d was closed again: %v", name, fd, err)
		}
		return
	}
	t.Skip("every old descriptor number is in use again")
}

// checkMapOnPlaceholder checks a map the load did not create: BpfMapFD
// reports its placeholder descriptor, every element operation with buffers
// of the right size reaches the kernel, which refuses the placeholder with
// EINVAL and no log of the port's, and BpfMapSetInitialValue and
// BpfMapSetAutocreate are EBUSY.
func checkMapOnPlaceholder(t *testing.T, m *BpfMap) {
	t.Helper()

	name := BpfMapName(m)
	if fd := BpfMapFD(m); fd < 0 || fdKind(fd) != "placeholder" {
		t.Errorf("%s: BpfMapFD %d is %s, want its placeholder", name, fd, fdKind(fd))
	}
	key, value := make([]byte, BpfMapKeySize(m)), make([]byte, BpfMapValueSize(m))
	if isPercpuMapType(BpfMapTypeOf(m)) {
		value = make([]byte, percpuValueSize(BpfMapValueSize(m), libbpfNumPossibleCPUs()))
	}
	for _, op := range mapElemOps {
		err := op.call(m, key, value)
		checkMapOpError(t, name+" "+op.name, err, op.name, unix.EINVAL)
		var lerr *Error
		if errors.As(err, &lerr) && lerr.Log != "" {
			t.Errorf("%s %s: log %q, want the kernel's refusal without one", name, op.name, lerr.Log)
		}
	}
	checkMapOpError(t, name+" set initial value", BpfMapSetInitialValue(m, make([]byte, BpfMapValueSize(m))),
		"bpf_map__set_initial_value", unix.EBUSY)
	checkMapOpError(t, name+" set autocreate", BpfMapSetAutocreate(m, true), "bpf_map__set_autocreate", unix.EBUSY)
}

// setMapFDs gives each of maps the descriptor number fd(i) for a relocation
// test that needs particular numbers, and returns the function that puts
// the maps' own descriptors back. Run it before the object is closed, so the
// close closes the maps' descriptors and not the stand-in numbers, which
// other files of the test process may hold.
func setMapFDs(maps []*BpfMap, fd func(i int) int) (restore func()) {
	saved := make([]int, len(maps))
	for i, m := range maps {
		saved[i], m.fd = m.fd, fd(i)
	}
	return func() {
		for i, m := range maps {
			m.fd = saved[i]
		}
	}
}

// TestPlaceholderFD checks the placeholder memfd: it is named
// libbpf-placeholder-fd and close-on-exec, a kernel that rejects
// MFD_NOEXEC_SEAL with EINVAL gets a second try without it, and any other
// error is returned at once.
func TestPlaceholderFD(t *testing.T) {
	var calls []int
	memfd := func(fail error) func(string, int) (int, error) {
		return func(name string, flags int) (int, error) {
			calls = append(calls, flags)
			if fail != nil && flags&unix.MFD_NOEXEC_SEAL != 0 {
				return -1, fail
			}
			return unix.MemfdCreate(name, flags)
		}
	}

	fd, err := placeholderFD(memfd(unix.EINVAL))
	if err != nil {
		t.Fatalf("placeholder after EINVAL: %v", err)
	}
	defer unix.Close(fd)
	want := []int{unix.MFD_CLOEXEC | unix.MFD_NOEXEC_SEAL, unix.MFD_CLOEXEC}
	if len(calls) != 2 || calls[0] != want[0] || calls[1] != want[1] {
		t.Errorf("memfd_create flags %#x, want %#x", calls, want)
	}
	if kind := fdKind(fd); kind != "placeholder" {
		t.Errorf("descriptor %d is %s, want a placeholder", fd, kind)
	}

	calls = nil
	if fd, err := placeholderFD(memfd(unix.EMFILE)); !errors.Is(err, unix.EMFILE) || fd != -1 || len(calls) != 1 {
		t.Errorf("placeholder after EMFILE = %d, %v after %d calls, want -1, EMFILE after 1", fd, err, len(calls))
	}

	fd, err = createPlaceholderFD()
	if err != nil {
		t.Fatalf("createPlaceholderFD: %v", err)
	}
	defer unix.Close(fd)
	if flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err != nil || flags&unix.FD_CLOEXEC == 0 {
		t.Errorf("descriptor flags %#x, %v, want FD_CLOEXEC", flags, err)
	}
}

// TestOpenMapPlaceholders opens objects with user, global data, .kconfig
// and struct_ops maps and checks that every map holds its own placeholder
// descriptor from the open on, while BpfMapFD reports -1 until the load.
func TestOpenMapPlaceholders(t *testing.T) {
	for _, name := range []string{"kprobe.bpf.o", "global_data.bpf.o", "kconfig.bpf.o", "map_autocreate.bpf.o", "struct_ops.bpf.o"} {
		t.Run(name, func(t *testing.T) {
			obj := openProg(t, name)
			if fds := placeholderFDs(t, obj); len(fds) == 0 {
				t.Fatal("object has no maps")
			}
		})
	}
}

// TestPlaceholdersClosedOnce checks that BpfObjectClose closes the
// placeholders of an opened object, and that a failed load closes them,
// leaving the maps without a descriptor; in both cases a later
// BpfObjectClose does not close the numbers again. The load fails while it
// resolves the .kconfig externs, before any syscall, so the test needs no
// privileges.
func TestPlaceholdersClosedOnce(t *testing.T) {
	t.Run("close", func(t *testing.T) {
		obj, err := BpfObjectOpenFile(progsDir+"/global_data.bpf.o", nil)
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		fds := placeholderFDs(t, obj)
		ids := fdFileIDs(t, fds)
		maps := objectMaps(obj)

		BpfObjectClose(obj)
		checkFDsClosed(t, "after close", fds, ids)
		for _, m := range maps {
			if m.fd != -1 {
				t.Errorf("%s: descriptor %d after close, want -1", BpfMapName(m), m.fd)
			}
		}
		checkNotClosedAgain(t, fds, func() { BpfObjectClose(obj) })
	})

	t.Run("failed load", func(t *testing.T) {
		kconfig := "CONFIG_TEST=gobpfgo\n"
		obj, err := BpfObjectOpenFile(progsDir+"/kconfig.bpf.o", &BpfObjectOpenOpts{Kconfig: &kconfig})
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		fds := placeholderFDs(t, obj)
		ids := fdFileIDs(t, fds)

		if err := BpfObjectLoad(obj); err == nil || !strings.Contains(err.Error(), "isn't a valid integer") {
			t.Fatalf("load: %v, want the CONFIG_TEST parse error", err)
		}
		checkFDsClosed(t, "after the failed load", fds, ids)
		for m := BpfObjectNextMap(obj, nil); m != nil; m = BpfObjectNextMap(obj, m) {
			checkMapWithoutFD(t, m)
		}
		checkNotClosedAgain(t, fds, func() { BpfObjectClose(obj) })
	})
}

// objectMaps returns the maps of obj in order.
func objectMaps(obj *BpfObject) []*BpfMap {
	var maps []*BpfMap
	for m := BpfObjectNextMap(obj, nil); m != nil; m = BpfObjectNextMap(obj, m) {
		maps = append(maps, m)
	}
	return maps
}

// TestBpfMapAutocreate checks the autocreate accessors: every map of an
// object starts with autocreate set, except the first map of a '?'
// struct_ops section; the setter changes it until the map counts as
// created, after a load attempt, when it is EBUSY; a nil map reports false
// and is EINVAL, and so is a map of a closed object.
func TestBpfMapAutocreate(t *testing.T) {
	obj := openProg(t, "map_autocreate.bpf.o")
	used := BpfObjectFindMapByName(obj, "used")
	for _, m := range objectMaps(obj) {
		if !BpfMapAutocreate(m) {
			t.Errorf("%s: autocreate false after open", BpfMapName(m))
		}
	}
	for _, v := range []bool{false, true, false} {
		if err := BpfMapSetAutocreate(used, v); err != nil || BpfMapAutocreate(used) != v {
			t.Errorf("set autocreate %v: %v, autocreate %v", v, err, BpfMapAutocreate(used))
		}
	}
	if BpfMapAutocreate(nil) {
		t.Error("autocreate of a nil map is true")
	}
	checkMapOpError(t, "set on nil", BpfMapSetAutocreate(nil, true), "bpf_map__set_autocreate", unix.EINVAL)

	stOps := openProg(t, "struct_ops.bpf.o")
	for _, m := range objectMaps(stOps) {
		if want := BpfMapName(m) != "gobpfgo_cc_off"; BpfMapAutocreate(m) != want {
			t.Errorf("struct_ops map %s: autocreate %v, want %v", BpfMapName(m), BpfMapAutocreate(m), want)
		}
	}

	kconfig := "CONFIG_TEST=gobpfgo\n"
	failed := openProgOpts(t, "kconfig.bpf.o", &BpfObjectOpenOpts{Kconfig: &kconfig})
	if err := BpfObjectLoad(failed); err == nil {
		t.Fatal("load with a bad CONFIG_TEST succeeded")
	}
	for _, m := range objectMaps(failed) {
		checkMapOpError(t, BpfMapName(m)+" after the failed load", BpfMapSetAutocreate(m, true),
			"bpf_map__set_autocreate", unix.EBUSY)
	}

	closed, err := BpfObjectOpenFile(progsDir+"/kprobe.bpf.o", nil)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	counts := BpfObjectFindMapByName(closed, "counts")
	BpfObjectClose(closed)
	checkMapOpError(t, "set after close", BpfMapSetAutocreate(counts, false), "bpf_map__set_autocreate", unix.EINVAL)
}

// placeholderFixture is the placeholder oracle's output.
type placeholderFixture struct {
	Kernel string            `json:"kernel"`
	Object string            `json:"object"`
	Cases  []placeholderCase `json:"cases"`
}

// placeholderCase is one case: how many placeholder memfds the open made,
// the maps after the open, the errnos of the reuse, the autocreate change
// and the load, and the maps at the end.
type placeholderCase struct {
	Name             string           `json:"name"`
	OpenPlaceholders int              `json:"open_placeholders"`
	Open             []placeholderMap `json:"open"`
	ReuseErrno       *int32           `json:"reuse_errno"`
	OffErrno         *int32           `json:"off_errno"`
	LoadErrno        *int32           `json:"load_errno"`
	Maps             []placeholderMap `json:"maps"`
	reuse, off       string
}

// placeholderMap is a map's state and, at the end of a case, whether its
// descriptor is a placeholder number the open made and the errno of each
// element operation and of the autocreate setter.
type placeholderMap struct {
	Name                 string `json:"name"`
	Autocreate           bool   `json:"autocreate"`
	FD                   string `json:"fd"`
	FDFromOpen           bool   `json:"fd_from_open"`
	LookupErrno          int32  `json:"lookup_errno"`
	UpdateErrno          int32  `json:"update_errno"`
	LookupAndDeleteErrno int32  `json:"lookup_and_delete_errno"`
	DeleteErrno          int32  `json:"delete_errno"`
	NextKeyErrno         int32  `json:"next_key_errno"`
	SetAutocreateErrno   int32  `json:"set_autocreate_errno"`
}

// placeholderCaseMaps are the maps each oracle case reuses and turns off.
var placeholderCaseMaps = map[string]struct{ reuse, off string }{
	"skip-unused": {off: "unused"},
	"skip-used":   {off: "used"},
	"reuse-used":  {reuse: "used", off: "unused"},
}

// TestPlaceholderOracle replays the placeholder oracle's cases on
// map_autocreate.bpf.o and compares with libbpf's: how many placeholder
// memfds the open made, the maps' autocreate flags, what their descriptors
// refer to and whether each is a number the open made, and the errnos of
// the reuse, the autocreate change, the load, every element operation and
// the setter. A map turned off keeps its placeholder, on which the kernel
// refuses every element operation with EINVAL; a created or reused map
// keeps the open's number; a failed load leaves no descriptor. Beyond the
// oracle it checks that each map's number is its own placeholder's, and
// that the close leaves none of them open. It needs root or CAP_BPF and
// skips otherwise.
func TestPlaceholderOracle(t *testing.T) {
	var f placeholderFixture
	readOracleJSON(t, "placeholder.json", &f)
	for _, want := range f.Cases {
		t.Run(want.Name, func(t *testing.T) {
			maps, ok := placeholderCaseMaps[want.Name]
			if !ok {
				t.Fatalf("no maps for case %s", want.Name)
			}
			want.reuse, want.off = maps.reuse, maps.off
			got := runPlaceholderCase(t, f.Object, want)
			comparePlaceholderCase(t, got, want)
		})
	}
}

// runPlaceholderCase runs the case c on the object name: it reuses an
// array for c.reuse, turns c.off off and loads when the oracle loaded, then
// records the maps as the oracle does. It also checks that each map's
// descriptor number is the placeholder's from the open, and that the close
// leaves them all closed.
func runPlaceholderCase(t *testing.T, name string, c placeholderCase) placeholderCase {
	t.Helper()

	before := placeholderSet(t, nil)
	obj, err := BpfObjectOpenFile(progsDir+"/"+name, nil)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer BpfObjectClose(obj)
	opened := placeholderSet(t, before)

	got := placeholderCase{Name: c.Name, OpenPlaceholders: len(opened)}
	numbers := make(map[*BpfMap]int)
	for _, m := range objectMaps(obj) {
		got.Open = append(got.Open, placeholderMapState(m))
		numbers[m] = m.fd
	}
	fds := placeholderFDs(t, obj)

	if c.reuse != "" {
		got.ReuseErrno = errnoPtr(reuseArray(t, BpfObjectFindMapByName(obj, c.reuse)))
	}
	if c.off != "" {
		got.OffErrno = errnoPtr(BpfMapSetAutocreate(BpfObjectFindMapByName(obj, c.off), false))
	}
	if c.LoadErrno != nil {
		got.LoadErrno = errnoPtr(BpfObjectLoad(obj))
	}
	for _, m := range objectMaps(obj) {
		if fd := BpfMapFD(m); fd >= 0 && fd != numbers[m] {
			t.Errorf("%s: BpfMapFD %d, want the placeholder's number %d", BpfMapName(m), fd, numbers[m])
		}
		state := placeholderMapOps(m)
		state.FDFromOpen = opened[BpfMapFD(m)]
		got.Maps = append(got.Maps, state)
	}

	ids := openFileIDs(fds)
	BpfObjectClose(obj)
	checkFDsClosed(t, "after close", fds, ids)
	return got
}

// openFileIDs returns the file of each descriptor of fds that is open.
func openFileIDs(fds map[string]int) map[string]fileID {
	ids := make(map[string]fileID)
	for name, fd := range fds {
		if id, ok := fdFileID(fd); ok {
			ids[name] = id
		}
	}
	return ids
}

// reuseArray gives m a new single-entry array with a 4-byte key and an
// 8-byte value and returns BpfMapReuseFD's error. It skips the test when
// the array cannot be created for lack of privileges.
func reuseArray(t *testing.T, m *BpfMap) error {
	t.Helper()

	fd, err := BpfMapCreate(BPF_MAP_TYPE_ARRAY, "gobpfgo_reuse", 4, 8, 1, nil)
	skipIfNotPermitted(t, err)
	if err != nil {
		t.Fatalf("BpfMapCreate: %v", err)
	}
	defer unix.Close(fd)
	return BpfMapReuseFD(m, fd)
}

// errnoPtr returns a pointer to the errno err carries, 0 for nil.
func errnoPtr(err error) *int32 {
	errno := int32(errnoOf(err))
	return &errno
}

// placeholderMapState records m's autocreate flag and what BpfMapFD
// returns for it.
func placeholderMapState(m *BpfMap) placeholderMap {
	return placeholderMap{Name: BpfMapName(m), Autocreate: BpfMapAutocreate(m), FD: fdKind(BpfMapFD(m))}
}

// placeholderMapOps records m's state, then runs every element operation
// with zeroed buffers of m's sizes and the autocreate setter with m's
// current flag, in the oracle's order, and records their errnos.
func placeholderMapOps(m *BpfMap) placeholderMap {
	key, nextKey := make([]byte, BpfMapKeySize(m)), make([]byte, BpfMapKeySize(m))
	value := make([]byte, BpfMapValueSize(m))

	got := placeholderMapState(m)
	got.LookupErrno = int32(errnoOf(BpfMapLookupElem(m, key, value, 0)))
	got.UpdateErrno = int32(errnoOf(BpfMapUpdateElem(m, key, value, 0)))
	got.LookupAndDeleteErrno = int32(errnoOf(BpfMapLookupAndDeleteElem(m, key, value, 0)))
	got.DeleteErrno = int32(errnoOf(BpfMapDeleteElem(m, key, 0)))
	got.NextKeyErrno = int32(errnoOf(BpfMapGetNextKey(m, nil, nextKey)))
	got.SetAutocreateErrno = int32(errnoOf(BpfMapSetAutocreate(m, BpfMapAutocreate(m))))
	return got
}

// comparePlaceholderCase compares a case the port ran with libbpf's.
func comparePlaceholderCase(t *testing.T, got, want placeholderCase) {
	t.Helper()

	if errno := derefErrno(got.LoadErrno); errno == int32(unix.EPERM) || errno == int32(unix.EACCES) {
		t.Skipf("bpf() not permitted: load errno %d", errno)
	}
	if got.OpenPlaceholders != want.OpenPlaceholders {
		t.Errorf("open made %d placeholders, want %d", got.OpenPlaceholders, want.OpenPlaceholders)
	}
	compareMapStates(t, "open", got.Open, want.Open)
	for _, e := range []struct {
		name      string
		got, want *int32
	}{{"reuse", got.ReuseErrno, want.ReuseErrno}, {"autocreate off", got.OffErrno, want.OffErrno}, {"load", got.LoadErrno, want.LoadErrno}} {
		if derefErrno(e.got) != derefErrno(e.want) || (e.got == nil) != (e.want == nil) {
			t.Errorf("%s errno = %v, want %v", e.name, errnoString(e.got), errnoString(e.want))
		}
	}
	compareMapStates(t, "end", got.Maps, want.Maps)
}

// compareMapStates compares the maps of one point of a case.
func compareMapStates(t *testing.T, what string, got, want []placeholderMap) {
	t.Helper()

	if len(got) != len(want) {
		t.Fatalf("%s: %d maps, want %d", what, len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%s: map %d = %+v, want %+v", what, i, got[i], want[i])
		}
	}
}

// derefErrno returns *p, or 0 for nil.
func derefErrno(p *int32) int32 {
	if p == nil {
		return 0
	}
	return *p
}

// errnoString formats an optional errno for a failure message.
func errnoString(p *int32) string {
	if p == nil {
		return "absent"
	}
	return strconv.Itoa(int(*p))
}

// TestBpfMapReuseKeepsPlaceholderNumber checks that BpfMapReuseFD moves
// the reused map onto the placeholder's number, so BpfMapFD reports that
// number from the reuse on and after the load. It needs root or CAP_BPF
// and skips otherwise.
func TestBpfMapReuseKeepsPlaceholderNumber(t *testing.T) {
	obj := openProg(t, "map_autocreate.bpf.o")
	used := BpfObjectFindMapByName(obj, "used")
	placeholder := used.fd

	if err := reuseArray(t, used); err != nil {
		t.Fatalf("BpfMapReuseFD: %v", err)
	}
	if fd := BpfMapFD(used); fd != placeholder || fdKind(fd) != "bpf-map" {
		t.Errorf("after the reuse: BpfMapFD %d is %s, want the kernel map on %d", fd, fdKind(fd), placeholder)
	}
	err := BpfObjectLoad(obj)
	skipIfNotPermitted(t, err)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	info, err := sys.MapInfoByFD(BpfMapFD(used))
	if err != nil || BpfMapFD(used) != placeholder || info.Name != "gobpfgo_reuse" {
		t.Errorf("after the load: BpfMapFD %d, info %+v, %v; want gobpfgo_reuse on %d", BpfMapFD(used), info, err, placeholder)
	}
}
