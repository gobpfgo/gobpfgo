// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>
#include <bpf_core_read.h>

/* The 32-bit BtfCustomPath fixture. handle_sample reads two pointers of
 * core_ptr_sample, the size of one of them, the offset of len and the size
 * of the struct through CO-RE relocations. A custom BTF from a 32-bit ELF
 * file resolves them with its 4-byte pointers: the pointer loads shrink to
 * 32 bits and the pointer size is 4.
 */
struct core_ptr_sample {
	int id;
	char *name;
	char *names[3];
	long long when;
	long len;
} __attribute__((preserve_access_index));

SEC("kprobe/do_sys_openat2")
int handle_sample(void *ctx) {
	struct core_ptr_sample *sample = ctx;
	int ret                        = 0;

	if (sample->name)
		ret += 1;

	if (sample->names[1])
		ret += 2;

	return ret + bpf_core_field_size(sample->name) + bpf_core_field_offset(sample->len) + bpf_core_type_size(struct core_ptr_sample);
}

char LICENSE[] SEC("license") = "GPL";
