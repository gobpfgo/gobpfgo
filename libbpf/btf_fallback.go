// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: bpf_object__elf_collect, kernel_needs_btf

//go:build linux && (amd64 || arm64)

package libbpf

// objectHasStructOps reports whether the object's ELF holds a struct_ops
// section, which libbpf records as efile.has_st_ops when it collects the
// sections and kernel_needs_btf reads. The name alone decides, as in
// bpf_object__elf_collect: a section without variables still makes the
// object's BTF mandatory.
func objectHasStructOps(obj *BpfObject) bool {
	if obj == nil || obj.elf == nil {
		return false
	}
	for i := 1; i < len(obj.elf.Sections); i++ {
		switch obj.elf.Sections[i].Name {
		case structOpsSec, structOpsLinkSec, "?" + structOpsSec, "?" + structOpsLinkSec:
			return true
		}
	}
	return false
}
