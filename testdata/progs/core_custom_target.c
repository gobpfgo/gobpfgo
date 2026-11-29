// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

// Custom target BTF for the BtfCustomPath tests. sp sits at offset 8, where
// no kernel's pt_regs has it, so a relocation that resolves to 8 used this
// file and not the running kernel's BTF.

struct pt_regs {
	unsigned long pad;
	unsigned long sp;
};

struct pt_regs target_regs;
