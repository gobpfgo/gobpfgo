// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// tracingMultiArch returns the suffix of tracing_multi.bpf.o's programs for
// the running architecture and the pattern their sections name, the
// architecture's getresuid and getresgid handlers; system calls without
// arguments, such as getpid, have no BTF function. It skips the test on
// another architecture.
func tracingMultiArch(t *testing.T) (suffix, pattern string) {
	t.Helper()

	switch runtime.GOARCH {
	case "amd64":
		return "x64", "__x64_sys_getres?id"
	case "arm64":
		return "arm64", "__arm64_sys_getres?id"
	}
	t.Skipf("tracing_multi.bpf.o has no programs for %s", runtime.GOARCH)
	return "", ""
}

// triggerTracingMulti calls getresuid and getresgid, the functions the
// architecture pattern of tracingMultiArch matches, a few times each.
func triggerTracingMulti() {
	for range 3 {
		unix.Getresuid()
		unix.Getresgid()
	}
}

// loadTracingMulti loads obj, an instance of tracing_multi.bpf.o. A kernel
// without tracing multi links refuses its programs; the test skips with the
// kernel's answer then, and when bpf() is not permitted.
func loadTracingMulti(t *testing.T, obj *BpfObject) {
	t.Helper()

	err := BpfObjectLoad(obj)
	if err == nil {
		return
	}
	skipIfNotPermitted(t, err)
	skipIfKernelLacksAttachType(t, "BPF_TRACE_FENTRY_MULTI", err)
	t.Fatalf("load tracing_multi.bpf.o: %v", err)
}

// attachTracingMulti attaches prog with attach. A kernel without the ftrace
// direct calls the link needs refuses it with EOPNOTSUPP, and the test
// skips with that answer.
func attachTracingMulti(t *testing.T, prog *BpfProgram, attach func(*BpfProgram) (*BpfLink, error)) *BpfLink {
	t.Helper()

	link, err := attach(prog)
	if errors.Is(err, unix.EOPNOTSUPP) {
		t.Skipf("kernel cannot create tracing multi links: %v", err)
	}
	if err != nil {
		t.Fatalf("attach %s: %v", prog.name, err)
	}
	return link
}

// TestBpfProgramAttachTracingMultiSections attaches the fentry.multi,
// fexit.multi and fsession.multi programs of tracing_multi.bpf.o through
// their sections, whose pattern matches the architecture's getresuid and
// getresgid handlers. The link must be a tracing multi link of the
// program's attach type on the traceable vmlinux functions the pattern
// matches, and after the system calls every function must have run
// the program, twice per call for the session program, which runs again on
// return. It skips on a kernel without tracing multi links, before Linux
// 7.2.
func TestBpfProgramAttachTracingMultiSections(t *testing.T) {
	suffix, pattern := tracingMultiArch(t)
	kernel, err := vmlinuxBTF()
	if err != nil {
		t.Skipf("kernel BTF: %v", err)
	}
	ids := collectBtfFuncIDsByGlob(kernel, pattern)
	if len(ids) < 2 {
		t.Fatalf("pattern %s matches %d traceable vmlinux functions, want several", pattern, len(ids))
	}

	for _, kind := range []string{"fentry", "fexit", "fsession"} {
		t.Run(kind, func(t *testing.T) {
			obj := openProg(t, "tracing_multi.bpf.o")
			loadTracingMulti(t, obj)
			prog := findProgram(t, obj, kind+"_multi_"+suffix)
			link := attachTracingMulti(t, prog, BpfProgramAttach)
			defer destroyLink(t, link)

			rows := checkTracingMultiLink(t, link, prog, len(ids))
			checkTracingMultiRows(t, rows, vmlinuxBTFObjID(t), ids, nil)
			triggerTracingMulti()

			minRuns := uint64(1)
			if kind == "fsession" {
				minRuns = 2
			}
			checkFunctionRuns(t, obj, kernel, ids, minRuns)
		})
	}
}

// TestBpfProgramAttachTracingMultiIDs attaches the bare fentry.multi program
// of tracing_multi.bpf.o by the BTF ids of the architecture's getresuid and
// getresgid handlers, with cookies 1 and 2. The link must carry
// each cookie with its id, and the program, which counts its runs by
// cookie, must run with each one. It skips on a kernel without tracing
// multi links.
func TestBpfProgramAttachTracingMultiIDs(t *testing.T) {
	_, pattern := tracingMultiArch(t)
	kernel, err := vmlinuxBTF()
	if err != nil {
		t.Skipf("kernel BTF: %v", err)
	}
	ids := collectBtfFuncIDsByGlob(kernel, pattern)
	if len(ids) == 0 || len(ids) >= tracingMultiCookieSlots {
		t.Fatalf("pattern %s matches %d traceable vmlinux functions, want 1 to %d", pattern, len(ids), tracingMultiCookieSlots-1)
	}
	cookies := make([]uint64, len(ids))
	for i := range cookies {
		cookies[i] = uint64(i + 1)
	}

	obj := openProg(t, "tracing_multi.bpf.o")
	loadTracingMulti(t, obj)
	prog := findProgram(t, obj, "fentry_multi_bare")
	opts := &BpfTracingMultiOpts{IDs: slices.Clone(ids), Cookies: slices.Clone(cookies)}
	link := attachTracingMulti(t, prog, func(p *BpfProgram) (*BpfLink, error) {
		return BpfProgramAttachTracingMulti(p, "", opts)
	})
	defer destroyLink(t, link)

	rows := checkTracingMultiLink(t, link, prog, len(ids))
	checkTracingMultiRows(t, rows, vmlinuxBTFObjID(t), ids, cookies)
	triggerTracingMulti()
	for _, cookie := range cookies {
		if got := mapU64At(t, obj, "cookies", uint32(cookie)); got == 0 {
			t.Errorf("cookie %d: no run, want one per call of its function", cookie)
		}
	}
	checkFunctionRuns(t, obj, kernel, ids, 1)
}

// TestBpfProgramAttachTracingMultiModule retargets the fentry.multi program
// of tracing_multi.bpf.o to a function of a loaded module, see
// findModuleAttachTarget, so it loads against the module's BTF object, and
// attaches it through its "module:function" section. The link must hold
// that function of the module's BTF object. It skips on a kernel without
// tracing multi links and when no module qualifies.
func TestBpfProgramAttachTracingMultiModule(t *testing.T) {
	target := findModuleAttachTarget(t)
	t.Logf("target %s: BTF object %d, type %d", target, target.btfObjID, target.btfID)
	obj := openRetargeted(t, "tracing_multi.bpf.o", target.String())
	loadTracingMulti(t, obj)
	prog := findProgram(t, obj, "fentry_multi_module")
	if prog.attachBTFObjFD == 0 {
		t.Fatalf("%s loaded against vmlinux, want the module %s", prog.name, target.module)
	}

	for name, attach := range map[string]func(*BpfProgram) (*BpfLink, error){
		"section": BpfProgramAttach,
		"pattern": func(p *BpfProgram) (*BpfLink, error) { return BpfProgramAttachTracingMulti(p, target.String(), nil) },
	} {
		t.Run(name, func(t *testing.T) {
			link := attachTracingMulti(t, prog, attach)
			defer destroyLink(t, link)
			rows := checkTracingMultiLink(t, link, prog, 1)
			checkTracingMultiRows(t, rows, target.btfObjID, []uint32{target.btfID}, nil)
		})
	}

	_, err := BpfProgramAttachTracingMulti(prog, target.fn, nil)
	checkAttachError(t, nil, err, "bpf_program__attach_tracing_multi", unix.EINVAL)
}

// tracingMultiCookieSlots is COOKIE_SLOTS of tracing_multi.bpf.c.
const tracingMultiCookieSlots = 8

// tracingMultiRow is one target line of a tracing multi link's fdinfo.
type tracingMultiRow struct {
	objID, btfID uint32
	cookie       uint64
	fn           string
}

// checkTracingMultiLink checks that link is a tracing multi link of prog
// with the program's attach type and cnt targets, and returns the targets
// its fdinfo lists.
func checkTracingMultiLink(t *testing.T, link *BpfLink, prog *BpfProgram, cnt int) []tracingMultiRow {
	t.Helper()

	checkLinkFdinfo(t, link, prog, "tracing_multi", map[string]string{
		"attach_type": strconv.Itoa(int(prog.expectedAttachType)),
		"cnt":         strconv.Itoa(cnt),
	})
	rows := tracingMultiRows(t, BpfLinkFD(link))
	if len(rows) != cnt {
		t.Fatalf("fdinfo lists %d targets, want %d", len(rows), cnt)
	}
	return rows
}

// tracingMultiRows parses the target lines that follow the "obj-id btf-id
// cookie func" header in the fdinfo of the tracing multi link fd.
func tracingMultiRows(t *testing.T, fd int) []tracingMultiRow {
	t.Helper()

	data, err := os.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", fd))
	if err != nil {
		t.Fatalf("read fdinfo: %v", err)
	}
	var rows []tracingMultiRow
	header := false
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		switch {
		case len(fields) >= 4 && fields[0] == "obj-id":
			header = true
		case header && len(fields) >= 4:
			objID, err1 := strconv.ParseUint(fields[0], 10, 32)
			btfID, err2 := strconv.ParseUint(fields[1], 10, 32)
			cookie, err3 := strconv.ParseUint(fields[2], 10, 64)
			if err := errors.Join(err1, err2, err3); err != nil {
				t.Fatalf("fdinfo target line %q: %v", line, err)
			}
			rows = append(rows, tracingMultiRow{uint32(objID), uint32(btfID), cookie, strings.Join(fields[3:], " ")})
		}
	}
	if !header {
		t.Fatalf("fdinfo has no target header:\n%s", data)
	}
	return rows
}

// checkTracingMultiRows checks that the link targets are the functions ids
// of the BTF object objID, in any order, each with its entry of cookies, or
// cookie 0 when cookies is nil.
func checkTracingMultiRows(t *testing.T, rows []tracingMultiRow, objID uint32, ids []uint32, cookies []uint64) {
	t.Helper()

	want := make(map[uint32]uint64, len(ids))
	for i, id := range ids {
		if cookies != nil {
			want[id] = cookies[i]
		} else {
			want[id] = 0
		}
	}
	for _, row := range rows {
		cookie, ok := want[row.btfID]
		switch {
		case !ok:
			t.Errorf("target %s: btf id %d, not one of %v", row.fn, row.btfID, ids)
		case row.objID != objID:
			t.Errorf("target %s: BTF object %d, want %d", row.fn, row.objID, objID)
		case row.cookie != cookie:
			t.Errorf("target %s: cookie %d, want %d", row.fn, row.cookie, cookie)
		}
		delete(want, row.btfID)
	}
	if len(want) != 0 {
		t.Errorf("fdinfo misses the targets %v", want)
	}
}

// vmlinuxBTFObjID returns the id of the vmlinux BTF object.
func vmlinuxBTFObjID(t *testing.T) uint32 {
	t.Helper()

	for id := uint32(0); ; {
		next, err := sys.BtfGetNextID(id)
		if err != nil {
			t.Fatalf("vmlinux BTF object not found: %v", err)
		}
		id = next
		fd, err := sys.BtfGetFDByID(id)
		if err != nil {
			continue
		}
		info, err := sys.BtfInfoByFD(fd, nil, make([]byte, btfModuleNameLen))
		unix.Close(fd)
		if err == nil && info.KernelBtf && info.Name == "vmlinux" {
			return id
		}
	}
}

// checkFunctionRuns checks that the hits map of obj, the program runs by the
// traced function's address, holds at least minRuns runs for each function
// ids of the kernel BTF names, at its /proc/kallsyms address.
func checkFunctionRuns(t *testing.T, obj *BpfObject, kernel *btf.Spec, ids []uint32, minRuns uint64) {
	t.Helper()

	hits := mapHits(t, obj)
	addrs := kallsymsTextAddrs(t)
	for _, id := range ids {
		fn, err := kernel.TypeByID(id)
		if err != nil {
			t.Fatalf("BTF id %d: %v", id, err)
		}
		addr, ok := addrs[fn.Name]
		if !ok {
			t.Errorf("%s: not in kallsyms", fn.Name)
			continue
		}
		if got := hits[addr]; got < minRuns {
			t.Errorf("%s at %#x: %d runs, want at least %d; runs by address %x", fn.Name, addr, got, minRuns, hits)
		}
	}
}

// mapHits returns the hits map of obj by key.
func mapHits(t *testing.T, obj *BpfObject) map[uint64]uint64 {
	t.Helper()

	m := BpfObjectFindMapByName(obj, "hits")
	if m == nil {
		t.Fatal("map hits not found")
	}
	hits := make(map[uint64]uint64)
	var key []byte
	next := make([]byte, 8)
	value := make([]byte, 8)
	for {
		err := BpfMapGetNextKey(m, key, next)
		if errors.Is(err, unix.ENOENT) {
			return hits
		}
		if err != nil {
			t.Fatalf("hits next key: %v", err)
		}
		if err := BpfMapLookupElem(m, next, value, 0); err != nil {
			t.Fatalf("hits lookup: %v", err)
		}
		hits[binary.NativeEndian.Uint64(next)] = binary.NativeEndian.Uint64(value)
		key = slices.Clone(next)
	}
}

// mapU64At returns the 64-bit value at key of the array map name of obj.
func mapU64At(t *testing.T, obj *BpfObject, name string, key uint32) uint64 {
	t.Helper()

	m := BpfObjectFindMapByName(obj, name)
	if m == nil {
		t.Fatalf("map %s not found", name)
	}
	k := binary.NativeEndian.AppendUint32(nil, key)
	value := make([]byte, 8)
	if err := BpfMapLookupElem(m, k, value, 0); err != nil {
		t.Fatalf("lookup %s[%d]: %v", name, key, err)
	}
	return binary.NativeEndian.Uint64(value)
}

// kallsymsTextAddrs returns the addresses of the vmlinux text symbols in
// /proc/kallsyms by name, the first one of a name. It skips the test when
// the kernel hides the addresses from the caller.
func kallsymsTextAddrs(t *testing.T) map[string]uint64 {
	t.Helper()

	f, err := os.Open("/proc/kallsyms")
	if err != nil {
		t.Skipf("kallsyms: %v", err)
	}
	defer f.Close()

	addrs := make(map[string]uint64)
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) != 3 || fields[1] != "t" && fields[1] != "T" {
			continue
		}
		addr, err := strconv.ParseUint(fields[0], 16, 64)
		if err != nil || addr == 0 {
			continue
		}
		if _, ok := addrs[fields[2]]; !ok {
			addrs[fields[2]] = addr
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("read kallsyms: %v", err)
	}
	if len(addrs) == 0 {
		t.Skip("kallsyms hides the symbol addresses from this caller")
	}
	return addrs
}
