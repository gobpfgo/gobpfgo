// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>

// One struct_ops map per case of the value the loader builds against the
// stand-in kernel BTF of struct_ops_target.c. The flavors of gobpfgo_ops
// all stand for the kernel's struct gobpfgo_ops. The object opens; the
// unit tests turn off every map but the ones a case needs, and on a real
// kernel the load fails on the first map, whose types the kernel lacks.

SEC("struct_ops/cases_run")
int cases_run(void *ctx) {
	return 0;
}

SEC("struct_ops/cases_other")
int cases_other(void *ctx) {
	return 0;
}

SEC("struct_ops/cases_cb")
int cases_cb(void *ctx) {
	return 0;
}

// The value the loader builds: run, val and tag are copied to the kernel's
// offsets, other stays NULL and the two members the kernel lacks are zero.
struct gobpfgo_ops___ok {
	int (*run)(void);
	unsigned int val;
	char tag[4];
	long gobpfgo_extra;
	int (*gobpfgo_cb)(void);
	int (*other)(void);
};

SEC(".struct_ops")
struct gobpfgo_ops___ok cases_ok = {
	.run = (void *)cases_run,
	.val = 7,
	.tag = "abc",
};

// A member the kernel lacks that is set: a value, or a program.
struct gobpfgo_ops___extra {
	long gobpfgo_extra;
};

SEC(".struct_ops")
struct gobpfgo_ops___extra cases_extra = {
	.gobpfgo_extra = 1,
};

struct gobpfgo_ops___cb {
	int (*gobpfgo_cb)(void);
};

SEC(".struct_ops")
struct gobpfgo_ops___cb cases_cb_set = {
	.gobpfgo_cb = (void *)cases_cb,
};

// A bitfield in the local struct, and in the kernel's.
struct gobpfgo_ops___lbf {
	unsigned int val : 3;
};

SEC(".struct_ops")
struct gobpfgo_ops___lbf cases_local_bf = {
	.val = 1,
};

struct gobpfgo_bf_ops {
	unsigned int bits;
};

SEC(".struct_ops")
struct gobpfgo_bf_ops cases_kern_bf = {
	.bits = 1,
};

// val as another kind, and as another size, than the kernel's.
struct gobpfgo_ops___kind {
	char val[4];
};

SEC(".struct_ops")
struct gobpfgo_ops___kind cases_kind = {
	.val = "xyz",
};

struct gobpfgo_ops___size {
	unsigned long long val;
};

SEC(".struct_ops")
struct gobpfgo_ops___size cases_size = {
	.val = 7,
};

// data is a function pointer here and a void pointer in the kernel.
struct gobpfgo_ops___data {
	int (*data)(void);
};

SEC(".struct_ops")
struct gobpfgo_ops___data cases_data = {
	.data = (void *)cases_other,
};

// The kernel has no value type, no struct, or a value type without the
// struct, for these.
struct gobpfgo_novalue_ops {
	int x;
};

SEC(".struct_ops")
struct gobpfgo_novalue_ops cases_novalue = {
	.x = 1,
};

struct gobpfgo_notype_ops {
	int x;
};

SEC(".struct_ops")
struct gobpfgo_notype_ops cases_notype = {
	.x = 1,
};

struct gobpfgo_nodata_ops {
	int (*run)(void);
};

SEC(".struct_ops")
struct gobpfgo_nodata_ops cases_nodata = {
	.run = (void *)cases_run,
};

// cases_run again, for another member of gobpfgo_ops and for the member
// of another struct_ops type: neither reuse is allowed with cases_ok.
struct gobpfgo_ops___reuse {
	int (*other)(void);
};

SEC(".struct_ops")
struct gobpfgo_ops___reuse cases_reuse_member = {
	.other = (void *)cases_run,
};

struct gobpfgo_other_ops {
	int (*run)(void);
};

SEC(".struct_ops")
struct gobpfgo_other_ops cases_reuse_type = {
	.run = (void *)cases_run,
};

// A '?' link section: its maps get BPF_F_LINK. libbpf strips the '?' while
// it reads the section's first variable, so only that map is not created.
SEC("?.struct_ops.link")
struct gobpfgo_ops___ok cases_link_off = {
	.run   = (void *)cases_run,
	.other = (void *)cases_other,
};

SEC("?.struct_ops.link")
struct gobpfgo_ops___ok cases_link_second = {
	.val = 2,
};

char LICENSE[] SEC("license") = "GPL";
