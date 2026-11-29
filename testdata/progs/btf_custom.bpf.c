// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>

/* The BtfCustomPath fixture. handle_regs reads pt_regs.sp through a CO-RE
 * relocation, which takes its offset from the custom BTF when the object is
 * opened with one. handle_fentry attaches to a kernel function and reads a
 * typed .ksyms variable; neither is in the custom BTF, so both resolve
 * against the running kernel's BTF. The variable is weak because the 5.10
 * BTF has no per-CPU variables; there it stays unresolved and the read is
 * dead code.
 */
struct pt_regs {
	unsigned long sp;
};

extern const int bpf_prog_active __ksym __weak;

/* .bss: the bpf_prog_active value handle_fentry saw. */
int seen_active;

SEC("kprobe/do_sys_openat2")
int handle_regs(void *ctx) {
	struct pt_regs *regs = ctx;

	return __builtin_preserve_access_index(regs->sp) != 0;
}

SEC("fentry/do_sys_openat2")
int handle_fentry(void *ctx) {
	const int *active;

	if (!bpf_ksym_exists(&bpf_prog_active))
		return 0;

	active      = bpf_this_cpu_ptr(&bpf_prog_active);
	seen_active = *active;
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
