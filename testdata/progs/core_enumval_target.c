// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

// Target BTF for core_enumval.bpf.c: the same enumerators with other values,
// one unsigned with bit 31 set and one negative.

enum ev_unsigned {
	EV_HIGH = 0x80000001U,
	EV_LOW  = 1,
};

enum ev_signed {
	EV_NEG = -3,
	EV_POS = 1,
};

enum ev_unsigned target_unsigned;
enum ev_signed target_signed;
