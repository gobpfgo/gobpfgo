// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	"golang.org/x/sys/unix"
)

// The tests in this file check the kernel BTF lookup of
// btf__load_vmlinux_btf: the image paths, the search order, the sysfs
// branch and the warnings, which a scratch harness linked against the pinned
// libbpf printed for the same inputs, and, as root, the image the lookup
// takes on this host when a mount namespace hides /sys/kernel/btf. Like
// capturePrints, the tests that look at the prints must not run in
// parallel.

// TestVmlinuxImagePaths checks the seven image paths in libbpf's search
// order, the release in each place its format names it, and that the
// release the lookup reads is the running kernel's.
func TestVmlinuxImagePaths(t *testing.T) {
	want := []string{
		"/boot/vmlinux-6.1.0-test",
		"/lib/modules/6.1.0-test/vmlinux-6.1.0-test",
		"/lib/modules/6.1.0-test/build/vmlinux",
		"/usr/lib/modules/6.1.0-test/kernel/vmlinux",
		"/usr/lib/debug/boot/vmlinux-6.1.0-test",
		"/usr/lib/debug/boot/vmlinux-6.1.0-test.debug",
		"/usr/lib/debug/lib/modules/6.1.0-test/vmlinux",
	}
	if got := vmlinuxImagePaths("6.1.0-test"); !slices.Equal(got, want) {
		t.Errorf("vmlinuxImagePaths = %q, want %q", got, want)
	}
	if got, want := unameRelease(), kernelRelease(t); got != want {
		t.Errorf("unameRelease = %q, want %q", got, want)
	}
}

// candidateFile is a file planted at a vmlinux image path: its bytes, or a
// directory, whether the test makes it unreadable, the warning libbpf
// prints when it refuses it, a format of the path or "" for none, and the
// BTF the lookup takes from it, nil when it does not parse.
type candidateFile struct {
	data       []byte
	dir        bool
	unreadable bool
	warn       string
	btf        []byte
}

// candidateFiles returns the files the lookup tests plant, by kind. An
// ELF object gives its .BTF section as written: libbpf's btf__parse leaves
// its DATASEC sizes as compiled, which BtfParse fills in.
func candidateFiles(t *testing.T) map[string]candidateFile {
	t.Helper()

	kprobePath := progsDir + "/kprobe.bpf.o"
	kprobe := readProg(t, "kprobe.bpf.o")
	kprobeBTF := readELFSection(t, kprobePath, ".BTF")
	dumpBTF := readELFSection(t, progsDir+"/dump.bpf.o", ".BTF")
	nobits, idx := withSectionType(t, kprobe, ".BTF", elf.SHT_NOBITS)
	sample := sampleBTF(t)
	return map[string]candidateFile{
		"raw":            {data: kprobeBTF, btf: kprobeBTF},
		"other raw":      {data: dumpBTF, btf: dumpBTF},
		"elf":            {data: kprobe, btf: kprobeBTF},
		"unreadable":     {data: kprobeBTF, unreadable: true, btf: kprobeBTF},
		"text":           {data: []byte("not btf\n"), warn: "failed to get EHDR from %s"},
		"short":          {data: []byte("x")},
		"directory":      {dir: true},
		"bad raw":        {data: append([]byte{0x9f, 0xeb, 1, 0}, make([]byte, 40)...)},
		"no .BTF":        {data: synthObjectWith(t), warn: "failed to find '.BTF' ELF section in %s"},
		"no sections":    {data: withoutSections(synthObjectWith(t)), warn: "failed to get e_shstrndx from %s"},
		"no names":       {data: withHeaderShstrndx(synthObjectWith(t), 0), warn: "failed to get section(1) name from %s"},
		"empty .BTF":     {data: synthObjectWith(t, dataSection(".BTF", []byte{}))},
		"nobits":         {data: nobits, warn: fmt.Sprintf("unexpected section type (%d) of section(%d, .BTF) from %%s", elf.SHT_NOBITS, idx)},
		"elf32":          {data: elf32BTFFile(sample), btf: sample},
		"elf32 no .BTF":  {data: elf32File(elfSection{".data", sample}), warn: "failed to find '.BTF' ELF section in %s"},
		"elf32 no names": {data: withHeaderShstrndx(elf32BTFFile(sample), 0), warn: "failed to get section(1) name from %s"},
	}
}

// The offsets of e_shoff and e_shnum in an ELF64 header.
const (
	ehShoffOff = 0x28
	ehShnumOff = 0x3c
)

// withoutSections returns a copy of the ELF64 image data whose header
// lists no section headers.
func withoutSections(data []byte) []byte {
	out := withHeaderShstrndx(data, 0)
	binary.LittleEndian.PutUint64(out[ehShoffOff:], 0)
	binary.LittleEndian.PutUint16(out[ehShnumOff:], 0)
	return out
}

// withHeaderShstrndx returns a copy of the little-endian ELF image data, of
// either class, whose header names section idx as the section names.
func withHeaderShstrndx(data []byte, idx uint16) []byte {
	out := bytes.Clone(data)
	off := elf64ShstrndxOff
	if elf.Class(data[elf.EI_CLASS]) == elf.ELFCLASS32 {
		off = elf32ShstrndxOff
	}
	binary.LittleEndian.PutUint16(out[off:], idx)
	return out
}

// plantCandidates returns the seven image paths of a test release under a
// new directory, with each candidate of files, by search position and
// kind, written at its place.
func plantCandidates(t *testing.T, files map[int]candidateFile) []string {
	t.Helper()

	root := t.TempDir()
	paths := vmlinuxImagePaths("6.1.0-test")
	for i := range paths {
		paths[i] = filepath.Join(root, paths[i])
	}
	for pos, file := range files {
		plantCandidate(t, paths[pos], file)
	}
	return paths
}

// plantCandidate writes file at path, making its directories.
func plantCandidate(t *testing.T, path string, file candidateFile) {
	t.Helper()

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("make the directory of %s: %v", path, err)
	}
	var err error
	switch {
	case file.dir:
		err = os.Mkdir(path, 0o755)
	case file.unreadable:
		err = os.WriteFile(path, file.data, 0)
	default:
		err = os.WriteFile(path, file.data, 0o644)
	}
	if err != nil {
		t.Fatalf("plant %s: %v", path, err)
	}
}

// searchCase plants files at some of the seven search positions and gives
// the position the search takes, -1 for none.
type searchCase struct {
	name  string
	files map[int]string
	want  int
}

// TestSearchVmlinuxImages checks that the search skips a missing file, an
// unreadable one, a directory and every file that does not parse, warning
// about those libbpf warns about, in order, and takes the first that
// parses, raw BTF or a 32-bit or 64-bit ELF image's .BTF as written, or
// fails with ESRCH and libbpf's message in the log. Root reads a file of
// mode 0, so the unreadable case skips as root.
func TestSearchVmlinuxImages(t *testing.T) {
	cases := []searchCase{
		{"missing files", map[int]string{6: "raw"}, 6},
		{"unreadable file", map[int]string{1: "unreadable", 6: "other raw"}, 6},
		{"files that are not BTF", map[int]string{0: "text", 1: "directory", 2: "short", 3: "no .BTF", 4: "nobits", 5: "elf", 6: "raw"}, 5},
		{"BTF that does not parse", map[int]string{0: "bad raw", 1: "empty .BTF", 3: "other raw"}, 3},
		{"first that parses", map[int]string{2: "other raw", 5: "raw"}, 2},
		{"32-bit images", map[int]string{0: "elf32 no names", 1: "elf32 no .BTF", 3: "elf32", 6: "raw"}, 3},
		{"none parses", map[int]string{0: "text", 1: "no sections", 2: "no names", 3: "no .BTF", 6: "short"}, -1},
		{"no image", nil, -1},
	}
	files := candidateFiles(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			planted := make(map[int]candidateFile, len(tc.files))
			for pos, kind := range tc.files {
				planted[pos] = files[kind]
				if files[kind].unreadable && os.Geteuid() == 0 {
					t.Skip("root reads a file of mode 0")
				}
			}
			paths := plantCandidates(t, planted)
			lookup := searchVmlinuxImages(paths)
			checkSearch(t, lookup, paths, planted, tc.want)
		})
	}
}

// checkSearch requires lookup to have taken the candidate at position want
// of paths, or none for -1, after the warnings of the planted candidates
// before it, in order.
func checkSearch(t *testing.T, lookup vmlinuxLookup, paths []string, planted map[int]candidateFile, want int) {
	t.Helper()

	searched := len(paths)
	if want >= 0 {
		searched = want + 1
	}
	var warnings []string
	for pos := range searched {
		if file, ok := planted[pos]; ok && file.warn != "" {
			warnings = append(warnings, fmt.Sprintf(file.warn, paths[pos]))
		}
	}
	if !slices.Equal(lookup.warnings, warnings) {
		t.Errorf("warnings = %q, want %q", lookup.warnings, warnings)
	}

	if want < 0 {
		if lookup.spec != nil || lookup.err == nil || lookup.err.Op != "btf__load_vmlinux_btf" ||
			lookup.err.Errno != unix.ESRCH || lookup.err.Log != "failed to find valid kernel BTF" {
			t.Errorf("lookup = %v, %v; want btf__load_vmlinux_btf with ESRCH and libbpf's message", lookup.spec, lookup.err)
		}
		return
	}
	if lookup.err != nil {
		t.Fatalf("lookup: %v", lookup.err)
	}
	if lookup.path != paths[want] {
		t.Errorf("path = %s, want %s", lookup.path, paths[want])
	}
	if !bytes.Equal(lookup.spec.Raw(), planted[want].btf) {
		t.Errorf("BTF of %s is not the planted BTF as written", lookup.path)
	}
}

// sysfsCase is a lookup with a stand-in for /sys/kernel/btf/vmlinux: the
// file planted there, nil for none, the errno and log the lookup fails
// with, 0 when it succeeds, and whether it searches the images.
type sysfsCase struct {
	name     string
	sysfs    string
	errno    unix.Errno
	log      string
	searched bool
}

// TestLookupVmlinuxBTFSysfs checks that a sysfs BTF that exists is the
// answer, whether it parses or not, without the image search: one that
// does not parse fails with its errno and libbpf's message after the warning
// the parse prints, if any. A missing one is warned about before the
// search's own warnings. %[1]s in a log is the sysfs path.
func TestLookupVmlinuxBTFSysfs(t *testing.T) {
	cases := []sysfsCase{
		{"raw BTF", "raw", 0, "", false},
		{"text", "text", libbpfErrnoFormat, "failed to get EHDR from %[1]s\nfailed to read kernel BTF from '%[1]s': -4001", false},
		{"bad raw BTF", "bad raw", unix.EINVAL, "failed to read kernel BTF from '%[1]s': -EINVAL", false},
		{"directory", "directory", unix.EIO, "failed to read kernel BTF from '%[1]s': -EIO", false},
		{"missing", "", 0, "", true},
	}
	files := candidateFiles(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sysfs := filepath.Join(t.TempDir(), "vmlinux")
			if tc.sysfs != "" {
				plantCandidate(t, sysfs, files[tc.sysfs])
			}
			var images []string
			lookup := lookupVmlinuxBTF(sysfs, func() []string {
				images = plantCandidates(t, map[int]candidateFile{3: files["no .BTF"], 5: files["elf"]})
				return images
			})
			if searched := images != nil; searched != tc.searched {
				t.Errorf("searched the images = %v, want %v", searched, tc.searched)
			}
			checkSysfsLookup(t, lookup, sysfs, images, files, tc)
		})
	}
}

// checkSysfsLookup requires lookup to be tc's outcome for the stand-in
// sysfs path: its failure, the BTF of the planted file, or, when the file
// is missing, the missing-sysfs warning followed by the warning about the
// ELF image without .BTF at images[3], and the image at images[5].
func checkSysfsLookup(t *testing.T, lookup vmlinuxLookup, sysfs string, images []string, files map[string]candidateFile, tc sysfsCase) {
	t.Helper()

	if tc.errno != 0 {
		log := fmt.Sprintf(tc.log, sysfs)
		if lookup.err == nil || lookup.err.Errno != tc.errno || lookup.err.Log != log || len(lookup.warnings) != 0 {
			t.Errorf("lookup = %v, warnings %q; want errno %d with log %q and no warning", lookup.err, lookup.warnings, tc.errno, log)
		}
		return
	}
	if lookup.err != nil {
		t.Fatalf("lookup: %v", lookup.err)
	}
	if !tc.searched {
		if lookup.path != sysfs || !bytes.Equal(lookup.spec.Raw(), files[tc.sysfs].btf) || len(lookup.warnings) != 0 {
			t.Errorf("lookup took %s with warnings %q, want the BTF of %s and none", lookup.path, lookup.warnings, sysfs)
		}
		return
	}
	warnings := []string{
		fmt.Sprintf("kernel BTF is missing at '%s', was CONFIG_DEBUG_INFO_BTF enabled?", sysfs),
		fmt.Sprintf(files["no .BTF"].warn, images[3]),
	}
	if !slices.Equal(lookup.warnings, warnings) {
		t.Errorf("warnings = %q, want %q", lookup.warnings, warnings)
	}
	if lookup.path != images[5] || !bytes.Equal(lookup.spec.Raw(), files["elf"].btf) {
		t.Errorf("lookup took %s, want the ELF image's BTF as written from %s", lookup.path, images[5])
	}
}

// firstHostImage returns the first vmlinux image of the running kernel that
// exists, and skips the test when there is none or when the test cannot
// read it as an ELF file with a .BTF section: the tests that use it expect
// the search to take it.
func firstHostImage(t *testing.T) string {
	t.Helper()

	for _, path := range vmlinuxImagePaths(unameRelease()) {
		f, err := elf.Open(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Skipf("vmlinux image %s is not an ELF file the test reads: %v", path, err)
		}
		defer f.Close()
		if f.Section(".BTF") == nil {
			t.Skipf("vmlinux image %s has no .BTF section", path)
		}
		return path
	}
	t.Skip("no vmlinux image on disk for this kernel")
	return ""
}

// TestVmlinuxBTFFromImage looks the kernel BTF up in a mount namespace where
// an empty tmpfs hides /sys/kernel/btf: the lookup prints libbpf's
// missing-sysfs warning alone and takes the running kernel's first vmlinux
// image, whose BTF is its .BTF section as written. That is the BTF libbpf's
// btf__parse gives for the image, which a scratch harness linked against the
// pinned libbpf confirmed for /lib/modules/6.18.63-3-lts/build/vmlinux on
// the 6.18 host. It needs root and an image.
func TestVmlinuxBTFFromImage(t *testing.T) {
	image := firstHostImage(t)
	want := readELFSection(t, image, ".BTF")

	forgetVmlinuxBTF(t)
	var spec *btf.Spec
	var lookupErr, setupErr error
	msgs := capturePrints(t, func() {
		setupErr = withHiddenDirs([]string{kernelBTFDir}, func() { spec, lookupErr = vmlinuxBTF() })
	})
	skipWithoutMountNamespace(t, setupErr)
	mustSucceed(t, "look the kernel BTF up", lookupErr)
	if found := vmlinuxBTFCache.found; found == nil || found.path != image {
		t.Errorf("lookup took %+v, want %s", found, image)
	}
	if !bytes.Equal(spec.Raw(), want) {
		t.Errorf("BTF of %s is not its .BTF section as written", image)
	}
	checkPrints(t, msgs, []printedMsg{warnMsg(btfMissingWarning)})
}

// TestLoadWithVmlinuxImage loads core_kernel.bpf.o, whose CO-RE relocations need
// the kernel BTF, and fentry.bpf.o, whose program's attach target
// BpfProgramSetAttachTarget looks up in it, in a mount namespace where
// /sys/kernel/btf is hidden. Each object takes the image's BTF from the
// process's one lookup, which the first object makes, prints libbpf's
// missing-sysfs warning once, as each libbpf object's own lookup does, and
// loads. It needs root and an image.
func TestLoadWithVmlinuxImage(t *testing.T) {
	firstHostImage(t)
	forgetVmlinuxBTF(t)

	setAttachTarget := func(obj *BpfObject) error {
		return BpfProgramSetAttachTarget(BpfObjectFindProgramByName(obj, "handle_fentry"), 0, "do_sys_openat2")
	}
	cases := []struct {
		name  string
		setup func(obj *BpfObject) error
	}{
		{"core_kernel.bpf.o", func(*BpfObject) error { return nil }},
		{"fentry.bpf.o", setAttachTarget},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			obj := openProg(t, tc.name)
			var setupErr, loadErr error
			msgs := capturePrints(t, func() {
				setupErr = withHiddenDirs([]string{kernelBTFDir}, func() {
					if loadErr = tc.setup(obj); loadErr == nil {
						loadErr = BpfObjectLoad(obj)
					}
				})
			})
			skipWithoutMountNamespace(t, setupErr)
			mustSucceed(t, "load", loadErr)
			checkPrints(t, msgs, []printedMsg{warnMsg(btfMissingWarning)})
		})
	}
}

// TestPrepareBtfCustomPathWithoutKernelBTF prepares core.bpf.o with
// BtfCustomPath naming a copy of the kernel's BTF, in a mount namespace that
// hides the kernel BTF and every vmlinux image: the custom path is the
// CO-RE target and the object does not need the kernel BTF, so the prepare
// neither looks it up nor prints. It needs root.
func TestPrepareBtfCustomPathWithoutKernelBTF(t *testing.T) {
	custom := filepath.Join(t.TempDir(), "vmlinux")
	if err := os.WriteFile(custom, requireKernelBTF(t).Raw(), 0o644); err != nil {
		t.Fatalf("copy the kernel BTF: %v", err)
	}
	obj := openProgOpts(t, "core.bpf.o", &BpfObjectOpenOpts{BtfCustomPath: &custom})

	forgetVmlinuxBTF(t)
	var setupErr, prepErr error
	msgs := capturePrints(t, func() {
		setupErr = withoutKernelBTF(func() { prepErr = BpfObjectPrepare(obj) })
	})
	skipWithoutMountNamespace(t, setupErr)
	mustSucceed(t, "prepare", prepErr)
	checkPrints(t, msgs, nil)
}

// TestModuleBTFOnVmlinuxImage parses the kernel's module BTFs, as the CO-RE
// relocation reads them, on top of the BTF the search takes from the running
// kernel's image: each module resolves a base type to the image's own
// decoded type, so its base is the image's BTF, and the image gives as many
// module BTFs as the sysfs BTF does, which a base that does not match the
// kernel's would not. It skips without an image or module BTF.
func TestModuleBTFOnVmlinuxImage(t *testing.T) {
	image := firstHostImage(t)
	lookup := searchVmlinuxImages([]string{image})
	if lookup.err != nil {
		t.Fatalf("search %s: %v", image, lookup.err)
	}

	kernels := loadAllowedKernelBTFs(lookup.spec, nil)
	if len(kernels) < 2 {
		t.Skip("no module BTF in /sys/kernel/btf")
	}
	want, err := lookup.spec.TypeByID(1)
	mustSucceed(t, "image type 1", err)
	for _, mod := range kernels[1:] {
		if got, err := mod.TypeByID(1); err != nil || got != want {
			t.Fatalf("module BTF resolves type 1 to %p (%v), not to the image's %p", got, err, want)
		}
	}
	if want := len(loadAllowedKernelBTFs(requireKernelBTF(t), nil)); len(kernels) != want {
		t.Errorf("image gives %d kernel BTFs, sysfs %d", len(kernels), want)
	}
}

// TestKernelBTFCache checks the process's cache of the kernel BTF lookup
// with a stand-in sysfs path that is missing: a failed lookup is not kept,
// so the next call searches again, a successful one is, so later calls
// search no more, and every call prints its lookup's warnings, as every
// btf__load_vmlinux_btf call does.
func TestKernelBTFCache(t *testing.T) {
	files := candidateFiles(t)
	sysfs := filepath.Join(t.TempDir(), "vmlinux")
	paths := plantCandidates(t, map[int]candidateFile{3: files["no .BTF"]})
	searches := 0
	images := func() []string {
		searches++
		return paths
	}
	warnings := []printedMsg{
		warnMsg(fmt.Sprintf("kernel BTF is missing at '%s', was CONFIG_DEBUG_INFO_BTF enabled?\n", sysfs)),
		warnMsg(fmt.Sprintf(files["no .BTF"].warn+"\n", paths[3])),
	}

	cache := new(kernelBTFCache)
	var err error
	msgs := capturePrints(t, func() { _, err = cache.get(sysfs, images) })
	if !errors.Is(err, unix.ESRCH) {
		t.Fatalf("lookup without an image = %v, want ESRCH", err)
	}
	checkPrints(t, msgs, warnings)

	plantCandidate(t, paths[5], files["elf"])
	for range 2 {
		var spec *btf.Spec
		msgs := capturePrints(t, func() { spec, err = cache.get(sysfs, images) })
		mustSucceed(t, "lookup with an image", err)
		if !bytes.Equal(spec.Raw(), files["elf"].btf) {
			t.Errorf("lookup did not take the image's BTF")
		}
		checkPrints(t, msgs, warnings)
	}
	if searches != 2 {
		t.Errorf("searched %d times, want 2: for the failure and for the BTF then kept", searches)
	}
}

// TestVmlinuxBTFLoadError checks the error an object's load fails with when
// the kernel BTF lookup fails: the lookup's errno and message, then
// libbpf's "Error loading vmlinux BTF" with that errno, for a search that
// finds no image and for a sysfs BTF that does not parse.
func TestVmlinuxBTFLoadError(t *testing.T) {
	dir := t.TempDir()
	badSysfs := filepath.Join(dir, "vmlinux")
	plantCandidate(t, badSysfs, candidateFiles(t)["bad raw"])
	cases := []struct {
		name  string
		sysfs string
		errno unix.Errno
		log   string
	}{
		{"no image", filepath.Join(dir, "missing"), unix.ESRCH, vmlinuxBTFNotFoundLog},
		{"sysfs BTF that does not parse", badSysfs, unix.EINVAL,
			fmt.Sprintf("failed to read kernel BTF from '%s': -EINVAL\nError loading vmlinux BTF: -EINVAL", badSysfs)},
	}
	for _, tc := range cases {
		var err error
		capturePrints(t, func() { _, err = new(kernelBTFCache).get(tc.sysfs, func() []string { return nil }) })
		var e *Error
		if !errors.As(vmlinuxBTFLoadError(err), &e) || e.Op != "bpf_object__load_vmlinux_btf" || e.Errno != tc.errno || e.Log != tc.log {
			t.Errorf("%s: %v, want bpf_object__load_vmlinux_btf with errno %d and log %q", tc.name, err, tc.errno, tc.log)
		}
	}
}
