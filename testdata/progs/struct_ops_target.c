// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

// A stand-in kernel BTF for the struct_ops unit tests: struct_ops value
// types and the structs they embed, the way the kernel declares
// bpf_struct_ops_<name> around struct <name>. It is built for its BTF and
// never loaded. The variables keep the types in the BTF.

struct gobpfgo_ops {
	unsigned long long pad;
	int (*run)(void);
	unsigned int val;
	char tag[4];
	int (*other)(void);
	void *data;
};

struct bpf_struct_ops_gobpfgo_ops {
	unsigned long long refcnt;
	unsigned long long state;
	struct gobpfgo_ops data;
};

// bits is a bitfield, which a struct_ops value cannot set.
struct gobpfgo_bf_ops {
	int (*run)(void);
	unsigned int bits : 3;
};

struct bpf_struct_ops_gobpfgo_bf_ops {
	unsigned long long common;
	struct gobpfgo_bf_ops data;
};

// Another struct_ops type, to reuse a program across types.
struct gobpfgo_other_ops {
	int (*run)(void);
};

struct bpf_struct_ops_gobpfgo_other_ops {
	unsigned long long common;
	struct gobpfgo_other_ops data;
};

// A value type whose struct the kernel does not have.
struct gobpfgo_inner {
	int x;
};

struct bpf_struct_ops_gobpfgo_notype_ops {
	struct gobpfgo_inner data;
};

// A struct and a value type that does not embed it.
struct gobpfgo_nodata_ops {
	int (*run)(void);
};

struct bpf_struct_ops_gobpfgo_nodata_ops {
	unsigned long long common;
};

struct bpf_struct_ops_gobpfgo_ops value_ops;
struct bpf_struct_ops_gobpfgo_bf_ops value_bf_ops;
struct bpf_struct_ops_gobpfgo_other_ops value_other_ops;
struct bpf_struct_ops_gobpfgo_notype_ops value_notype_ops;
struct bpf_struct_ops_gobpfgo_nodata_ops value_nodata_ops;
struct gobpfgo_nodata_ops nodata_ops;
