// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

#include "textflag.h"

// func loadAcquire64(ptr uintptr) uint64
TEXT ·loadAcquire64(SB), NOSPLIT, $0-16
	MOVD ptr+0(FP), R0
	LDAR (R0), R1
	MOVD R1, ret+8(FP)
	RET

// func storeRelease64(ptr uintptr, val uint64)
TEXT ·storeRelease64(SB), NOSPLIT, $0-16
	MOVD ptr+0(FP), R0
	MOVD val+8(FP), R1
	STLR R1, (R0)
	RET

// func exchange32(ptr uintptr, val uint32) uint32
//
// The load-acquire and store-release exclusive pair is the ARMv8.0 form of
// an acquire-release exchange, so it needs no LSE atomics.
TEXT ·exchange32(SB), NOSPLIT, $0-20
	MOVD ptr+0(FP), R0
	MOVW val+8(FP), R1
again:
	LDAXRW (R0), R2
	STLXRW R1, (R0), R3
	CBNZ R3, again
	MOVW R2, ret+16(FP)
	RET
