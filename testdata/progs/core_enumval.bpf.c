// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

// CO-RE enum value relocations of 32-bit enumerators with bit 31 set. clang
// writes an unsigned enum's value zero-extended into the instruction and a
// signed one's sign-extended, and records the signedness in the enum's kind
// flag. core_enumval_target.c holds other values for the same names, so the
// relocation also shows how the target value is widened.

#include <linux/bpf.h>
#include <bpf_helpers.h>
#include <bpf_core_read.h>

enum ev_unsigned {
	EV_HIGH = 0x80000000U,
	EV_LOW  = 1,
};

enum ev_signed {
	EV_NEG = -2,
	EV_POS = 1,
};

SEC("kprobe/do_sys_openat2")
int handle_enumval(void *ctx) {
	__u64 high = bpf_core_enum_value(enum ev_unsigned, EV_HIGH);
	__u64 neg  = bpf_core_enum_value(enum ev_signed, EV_NEG);

	return (high >> 31) + neg;
}

char LICENSE[] SEC("license") = "GPL";
