// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include "oracle.h"

#include "btf.h"
#include "libbpf.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static void dump_printf(void *ctx, const char *fmt, va_list args) {
	(void)ctx;
	vprintf(fmt, args);
}

int oracle_dump(const char *path) {
	struct btf *btf;
	struct btf_dump *dump;
	long err;

	btf = btf__parse(path, NULL);
	err = libbpf_get_error(btf);
	if (err) {
		fprintf(stderr, "parse %s: %s\n", path, strerror((int)-err));
		return 1;
	}

	dump = btf_dump__new(btf, dump_printf, NULL, NULL);
	err  = libbpf_get_error(dump);
	if (err) {
		fprintf(stderr, "btf_dump__new: %s\n", strerror((int)-err));
		btf__free(btf);
		return 1;
	}

	for (__u32 id = 1; id < btf__type_cnt(btf); id++) {
		if (btf_dump__dump_type(dump, id)) {
			fprintf(stderr, "btf_dump__dump_type %u failed\n", id);
			btf_dump__free(dump);
			btf__free(btf);
			return 1;
		}
	}

	btf_dump__free(dump);
	btf__free(btf);
	return 0;
}

static int dump_decl_common(const char *path, bool strip_mods) {
	LIBBPF_OPTS(btf_dump_emit_type_decl_opts, opts, .field_name = "field", .strip_mods = strip_mods);
	struct btf *btf;
	struct btf_dump *dump;
	long err;

	btf = btf__parse(path, NULL);
	err = libbpf_get_error(btf);
	if (err) {
		fprintf(stderr, "parse %s: %s\n", path, strerror((int)-err));
		return 1;
	}

	dump = btf_dump__new(btf, dump_printf, NULL, NULL);
	err  = libbpf_get_error(dump);
	if (err) {
		fprintf(stderr, "btf_dump__new: %s\n", strerror((int)-err));
		btf__free(btf);
		return 1;
	}

	for (__u32 id = 1; id < btf__type_cnt(btf); id++) {
		switch (btf_kind(btf__type_by_id(btf, id))) {
		case BTF_KIND_VAR:
		case BTF_KIND_DATASEC:
		case BTF_KIND_FUNC:
		case BTF_KIND_DECL_TAG:
			continue;
		}
		if (btf_dump__emit_type_decl(dump, id, &opts)) {
			fprintf(stderr, "btf_dump__emit_type_decl %u failed\n", id);
			btf_dump__free(dump);
			btf__free(btf);
			return 1;
		}
		printf(";\n");
	}

	btf_dump__free(dump);
	btf__free(btf);
	return 0;
}

int oracle_dump_decl(const char *path) {
	return dump_decl_common(path, false);
}

int oracle_dump_decl_strip(const char *path) {
	return dump_decl_common(path, true);
}

/*
 * oracle_dump_tags_btf writes raw BTF, built with libbpf's own API, whose
 * tags clang cannot emit: a plain type tag named arena, a kflagged type tag
 * and kflagged decl tags on a struct, a member and a typedef, and decl tags
 * on two plain type tags, with component_idx -1 on one and 0 on the other.
 * The struct tags references every tagged pointer, so a dump of it prints
 * each tag in its type chain.
 */
int oracle_dump_tags_btf(void) {
	struct btf *btf = btf__new_empty();
	const void *raw;
	__u32 size;
	int i, arena, attr, user, rcu, st, td;

	if (libbpf_get_error(btf)) {
		fprintf(stderr, "btf__new_empty failed\n");
		return 1;
	}
	i     = btf__add_int(btf, "int", 4, BTF_INT_SIGNED);
	arena = btf__add_ptr(btf, btf__add_type_tag(btf, "arena", i));
	attr  = btf__add_ptr(btf, btf__add_type_attr(btf, "__attribute__((noderef))", i));
	user  = btf__add_type_tag(btf, "user", i);
	btf__add_decl_attr(btf, "__user", user, -1);
	btf__add_decl_tag(btf, "user_ptr", user, -1);
	user = btf__add_ptr(btf, user);
	rcu  = btf__add_type_tag(btf, "rcu", i);
	btf__add_decl_tag(btf, "rcu_member", rcu, 0);
	rcu = btf__add_ptr(btf, rcu);

	st = btf__add_struct(btf, "tags", 32);
	btf__add_field(btf, "arena_ptr", arena, 0, 0);
	btf__add_field(btf, "attr_ptr", attr, 64, 0);
	btf__add_field(btf, "user_ptr", user, 128, 0);
	btf__add_field(btf, "rcu_ptr", rcu, 192, 0);
	btf__add_decl_attr(btf, "__attribute__((preserve_access_index))", st, -1);
	btf__add_decl_attr(btf, "__attribute__((aligned(8)))", st, 0);
	td = btf__add_typedef(btf, "tagged_int", i);
	btf__add_decl_attr(btf, "__attribute__((aligned(16)))", td, -1);

	raw = btf__raw_data(btf, &size);
	if (!raw || fwrite(raw, 1, size, stdout) != size) {
		fprintf(stderr, "write the tag BTF failed\n");
		btf__free(btf);
		return 1;
	}
	btf__free(btf);
	return 0;
}
