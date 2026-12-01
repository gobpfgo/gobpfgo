// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/btf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: btf__load_vmlinux_btf, btf_parse_raw_mmap

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"fmt"
	"sync"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	"golang.org/x/sys/unix"
)

// vmlinuxBTFPath is where the running kernel exposes its own BTF.
const vmlinuxBTFPath = "/sys/kernel/btf/vmlinux"

// vmlinuxImageLocations are the vmlinux images searched for the kernel BTF,
// in order, when vmlinuxBTFPath is missing. %[1]s is the kernel release.
var vmlinuxImageLocations = []string{
	"/boot/vmlinux-%[1]s",
	"/lib/modules/%[1]s/vmlinux-%[1]s",
	"/lib/modules/%[1]s/build/vmlinux",
	"/usr/lib/modules/%[1]s/kernel/vmlinux",
	"/usr/lib/debug/boot/vmlinux-%[1]s",
	"/usr/lib/debug/boot/vmlinux-%[1]s.debug",
	"/usr/lib/debug/lib/modules/%[1]s/vmlinux",
}

// vmlinuxImagePaths returns the vmlinux image paths of the kernel release,
// in search order.
func vmlinuxImagePaths(release string) []string {
	paths := make([]string, len(vmlinuxImageLocations))
	for i, loc := range vmlinuxImageLocations {
		paths[i] = fmt.Sprintf(loc, release)
	}
	return paths
}

// unameRelease returns the running kernel's release as uname(2) reports
// it, or "" when uname fails, whose result libbpf does not check either.
func unameRelease() string {
	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil {
		return ""
	}
	return unix.ByteSliceToString(uts.Release[:])
}

// vmlinuxLookup is the outcome of one search for the running kernel's BTF:
// the BTF and the file it came from, or the failure, and the warnings libbpf
// prints on the way, in order and without their newline.
type vmlinuxLookup struct {
	spec     *btf.Spec
	path     string
	warnings []string
	err      *Error
}

// lookupVmlinuxBTF finds the running kernel's BTF as libbpf's
// btf__load_vmlinux_btf does, with sysfsPath for /sys/kernel/btf/vmlinux and
// images giving the vmlinux images to search. A sysfsPath that exists is
// the answer, its BTF or its failure; only a missing one is warned about
// and leads to the search, which takes the first image that parses, as
// searchVmlinuxImages describes. images is called only then, as libbpf
// reads the release only then.
func lookupVmlinuxBTF(sysfsPath string, images func() []string) vmlinuxLookup {
	if unix.Faccessat(unix.AT_FDCWD, sysfsPath, unix.F_OK, unix.AT_EACCESS) == nil {
		return readSysfsBTF(sysfsPath)
	}
	missing := fmt.Sprintf("kernel BTF is missing at '%s', was CONFIG_DEBUG_INFO_BTF enabled?", sysfsPath)
	lookup := searchVmlinuxImages(images())
	lookup.warnings = append([]string{missing}, lookup.warnings...)
	return lookup
}

// readSysfsBTF parses the kernel's raw BTF at path. A failure is final, with
// the parse's errno and libbpf's message in the log, after the warning the
// parse would print, if any: libbpf does not search the images then.
func readSysfsBTF(path string) vmlinuxLookup {
	file := parseBTFFileAsIs(path)
	if file.err == nil {
		return vmlinuxLookup{spec: file.spec, path: path}
	}
	log := fmt.Sprintf("failed to read kernel BTF from '%s': %s", path, libbpfErrstr(file.err.Errno))
	if file.warn != "" {
		log = file.warn + "\n" + log
	}
	return vmlinuxLookup{err: &Error{Op: "btf__load_vmlinux_btf", Errno: file.err.Errno, Path: path, Log: log}}
}

// searchVmlinuxImages returns the BTF of the first of paths that the
// process may read, by its effective ids, and that parses as a BTF file, raw
// or the .BTF section of an ELF image, with the DATASEC sizes as written, as
// btf__parse reads it. A path that cannot be read is skipped silently, and
// one that does not parse is skipped after the warning its parse prints, if
// any, as btfFile describes. Without one the lookup fails with ESRCH and
// libbpf's "failed to find valid kernel BTF" in the log, not printed.
// libbpf's per-path messages are debug messages and are not printed.
func searchVmlinuxImages(paths []string) vmlinuxLookup {
	var warnings []string
	for _, path := range paths {
		if unix.Faccessat(unix.AT_FDCWD, path, unix.R_OK, unix.AT_EACCESS) != nil {
			continue
		}
		file := parseBTFFileAsIs(path)
		if file.warn != "" {
			warnings = append(warnings, file.warn)
		}
		if file.err == nil {
			return vmlinuxLookup{spec: file.spec, path: path, warnings: warnings}
		}
	}
	return vmlinuxLookup{
		warnings: warnings,
		err:      &Error{Op: "btf__load_vmlinux_btf", Errno: unix.ESRCH, Log: "failed to find valid kernel BTF"},
	}
}

// kernelBTFCache keeps the first lookup of the running kernel's BTF that
// succeeded, which the objects' loads, CO-RE relocations and attach target
// lookups share. A failed lookup is not kept.
type kernelBTFCache struct {
	mu    sync.Mutex
	found *vmlinuxLookup
}

// vmlinuxBTFCache is the process's cache. The tests swap in a fresh one to
// look the kernel BTF up again in another mount namespace.
var vmlinuxBTFCache = new(kernelBTFCache)

// get returns the BTF of c's successful lookup or else of a new lookup, as
// lookupVmlinuxBTF describes for sysfsPath and images, which it keeps when
// it succeeds; lookups are made one at a time. Every call prints the
// warnings of the lookup it returns, as every btf__load_vmlinux_btf call
// does, and returns a copy of its failure, an *Error the caller may extend.
// The BTF is read-only and shared.
func (c *kernelBTFCache) get(sysfsPath string, images func() []string) (*btf.Spec, error) {
	c.mu.Lock()
	lookup := c.found
	if lookup == nil {
		next := lookupVmlinuxBTF(sysfsPath, images)
		lookup = &next
		if next.err == nil {
			c.found = lookup
		}
	}
	c.mu.Unlock()

	for _, warning := range lookup.warnings {
		prWarn("%s\n", warning)
	}
	if lookup.err != nil {
		e := *lookup.err
		return nil, &e
	}
	return lookup.spec, nil
}

// vmlinuxBTF returns the running kernel's BTF, from /sys/kernel/btf/vmlinux
// or the vmlinux images of the running release, as kernelBTFCache.get
// describes: the first BTF found is kept for the process, and a failure is
// looked up again on the next call, as libbpf looks it up for every object.
func vmlinuxBTF() (*btf.Spec, error) {
	return vmlinuxBTFCache.get(vmlinuxBTFPath, func() []string {
		return vmlinuxImagePaths(unameRelease())
	})
}
