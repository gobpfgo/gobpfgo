// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

#include "textflag.h"

// func loadAcquire64(ptr uintptr) uint64
TEXT ·loadAcquire64(SB), NOSPLIT, $0-16
	MOVQ ptr+0(FP), AX
	MOVQ (AX), AX
	MOVQ AX, ret+8(FP)
	RET

// func storeRelease64(ptr uintptr, val uint64)
TEXT ·storeRelease64(SB), NOSPLIT, $0-16
	MOVQ ptr+0(FP), AX
	MOVQ val+8(FP), BX
	MOVQ BX, (AX)
	RET

// func exchange32(ptr uintptr, val uint32) uint32
//
// XCHG with a memory operand is locked, so it is a full barrier.
TEXT ·exchange32(SB), NOSPLIT, $0-20
	MOVQ ptr+0(FP), BX
	MOVL val+8(FP), AX
	XCHGL AX, 0(BX)
	MOVL AX, ret+16(FP)
	RET
