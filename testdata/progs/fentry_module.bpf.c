// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>

#include "module_target.h"

/*
 * The load resolves the target to the module's BTF object and the function's
 * id in it; the test attaches the program and reads the link's target ids.
 */
SEC("fentry/" MODULE_TARGET)
int handle_module_fentry(void *ctx) {
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
