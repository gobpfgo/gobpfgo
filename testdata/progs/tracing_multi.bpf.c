// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>

#include "module_target.h"

/*
 * The x86-64 and arm64 system call handlers of getresuid and getresgid. The
 * tests attach the programs of their architecture.
 */
#define X64_TARGETS "__x64_sys_getres?id"
#define ARM64_TARGETS "__arm64_sys_getres?id"

/* The number of slots of cookies, the counts by attach cookie. */
#define COOKIE_SLOTS 8

/* counts is the number of runs, which the attach oracle reads. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} counts SEC(".maps");

/* hits counts the runs by the address of the traced function. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u64);
	__type(value, __u64);
} hits SEC(".maps");

/* cookies counts the runs by attach cookie, for cookies below 8. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, COOKIE_SLOTS);
	__type(key, __u32);
	__type(value, __u64);
} cookies SEC(".maps");

static __always_inline void count(void *map, __u32 key) {
	__u64 *value = bpf_map_lookup_elem(map, &key);

	if (value)
		__sync_fetch_and_add(value, 1);
}

static __always_inline int record(void *ctx) {
	__u64 ip  = bpf_get_func_ip(ctx);
	__u64 one = 1;
	__u64 *value;

	count(&counts, 0);
	value = bpf_map_lookup_elem(&hits, &ip);
	if (value)
		__sync_fetch_and_add(value, 1);
	else
		bpf_map_update_elem(&hits, &ip, &one, BPF_NOEXIST);

	return 0;
}

SEC("fentry.multi/" X64_TARGETS)
int fentry_multi_x64(void *ctx) {
	return record(ctx);
}

SEC("fentry.multi/" ARM64_TARGETS)
int fentry_multi_arm64(void *ctx) {
	return record(ctx);
}

SEC("fexit.multi/" X64_TARGETS)
int fexit_multi_x64(void *ctx) {
	return record(ctx);
}

SEC("fexit.multi/" ARM64_TARGETS)
int fexit_multi_arm64(void *ctx) {
	return record(ctx);
}

/* A session program returning 0 on entry runs again on return. */
SEC("fsession.multi/" X64_TARGETS)
int fsession_multi_x64(void *ctx) {
	return record(ctx);
}

SEC("fsession.multi/" ARM64_TARGETS)
int fsession_multi_arm64(void *ctx) {
	return record(ctx);
}

/* The bare section names no functions; the test attaches it by BTF id. */
SEC("fentry.multi")
int fentry_multi_bare(void *ctx) {
	__u64 cookie = bpf_get_attach_cookie(ctx);

	record(ctx);
	if (cookie < COOKIE_SLOTS)
		count(&cookies, (__u32)cookie);

	return 0;
}

SEC("fentry.multi/" MODULE_TARGET)
int fentry_multi_module(void *ctx) {
	return record(ctx);
}

char LICENSE[] SEC("license") = "GPL";
