// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include "oracle.h"

#include "libbpf.h"

#include <linux/bpf.h>

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * A custom path case opens object from the progs directory with
 * btf_custom_path set and loads it. path is the custom path's file in the
 * progs directory, or, when absent, a path of path_len 'a' bytes; raw uses
 * path as it is, not in the progs directory.
 */
struct custom_path_case {
	const char *name;
	const char *object;
	const char *path;
	bool raw;
	size_t path_len;
};

static const struct custom_path_case custom_path_cases[] = {
	{.name = "missing", .object = "core_kernel.bpf.o", .path = "gobpfgo-missing.btf"},
	{.name = "empty", .object = "core_kernel.bpf.o", .path = "", .raw = true},
	{.name = "directory", .object = "core_kernel.bpf.o", .path = "."},
	{.name = "not-elf", .object = "core_kernel.bpf.o", .path = "core_custom_target.c"},
	{.name = "no-btf", .object = "core_kernel.bpf.o", .path = "usdt_target"},
	{.name = "no-core", .object = "kprobe.bpf.o", .path = "gobpfgo-missing.btf"},
	{.name = "name-too-long", .object = "core_kernel.bpf.o", .path_len = PATH_MAX - 1},
	{.name = "path-too-long", .object = "core_kernel.bpf.o", .path_len = PATH_MAX},
};

/*
 * custom_path returns the btf_custom_path of c in a new string, which the
 * caller frees.
 */
static char *custom_path(const char *dir, const struct custom_path_case *c) {
	char *path;

	if (!c->path) {
		path = malloc(c->path_len + 1);
		if (path) {
			memset(path, 'a', c->path_len);
			path[c->path_len] = '\0';
		}
		return path;
	}

	if (c->raw)
		return strdup(c->path);

	path = malloc(strlen(dir) + strlen(c->path) + 2);
	if (path)
		sprintf(path, "%s/%s", dir, c->path);
	return path;
}

/*
 * open_custom opens dir/object with btf_custom_path set to path and
 * returns the object, or NULL with the open errno in *open_errno.
 */
static struct bpf_object *open_custom(const char *dir, const char *object, const char *path, int *open_errno) {
	LIBBPF_OPTS(bpf_object_open_opts, opts, .btf_custom_path = path);
	char file[PATH_MAX];
	struct bpf_object *obj;
	long err;

	snprintf(file, sizeof(file), "%s/%s", dir, object);
	obj         = bpf_object__open_file(file, &opts);
	err         = libbpf_get_error(obj);
	*open_errno = (int)-err;
	return err ? NULL : obj;
}

/*
 * custom_case_json prints the errno of the open and of the load of one
 * custom path case; the load errno is absent when the open failed.
 */
static int custom_case_json(struct json *j, const char *dir, const struct custom_path_case *c) {
	struct bpf_object *obj;
	int open_errno;
	char *path;

	path = custom_path(dir, c);
	if (!path)
		return 1;

	obj = open_custom(dir, c->object, path, &open_errno);
	free(path);

	json_obj_begin_compact(j, NULL);
	json_str(j, "name", c->name);
	json_str(j, "object", c->object);
	json_s32(j, "open_errno", open_errno);
	if (obj) {
		json_s32(j, "load_errno", -bpf_object__load(obj));
		bpf_object__close(obj);
	}
	json_obj_end(j);
	return 0;
}

/*
 * custom_load_json loads btf_custom.bpf.o with core_custom_target.bpf.o as
 * its custom BTF and prints the load errno, whether each program loaded,
 * and the final instructions of handle_regs, whose CO-RE relocation the
 * custom BTF resolves; handle_fentry's instructions hold the running
 * kernel's BTF ids and are not printed.
 */
static int custom_load_json(struct json *j, const char *dir) {
	char target[PATH_MAX];
	struct bpf_program *prog;
	struct bpf_object *obj;
	int open_errno;

	snprintf(target, sizeof(target), "%s/%s", dir, "core_custom_target.bpf.o");
	obj = open_custom(dir, "btf_custom.bpf.o", target, &open_errno);
	if (!obj) {
		fprintf(stderr, "open btf_custom.bpf.o: %s\n", strerror(open_errno));
		return 1;
	}

	json_str(j, "object", "btf_custom.bpf.o");
	json_str(j, "target", "core_custom_target.bpf.o");
	json_s32(j, "load_errno", -bpf_object__load(obj));
	json_arr_begin(j, "programs");
	bpf_object__for_each_program(prog, obj) {
		json_obj_begin_compact(j, NULL);
		json_str(j, "name", bpf_program__name(prog));
		json_bool(j, "loaded", bpf_program__fd(prog) >= 0);
		if (strcmp(bpf_program__name(prog), "handle_regs") == 0)
			json_hex(j, "insns", (const uint8_t *)bpf_program__insns(prog), bpf_program__insn_cnt(prog) * sizeof(struct bpf_insn));
		json_obj_end(j);
	}
	json_arr_end(j);

	bpf_object__close(obj);
	return 0;
}

/*
 * oracle_btf_custom prints how libbpf uses btf_custom_path, for the objects
 * in the progs directory dir: the load of btf_custom.bpf.o against
 * core_custom_target.bpf.o, then the open and load errnos of each custom
 * path case. It needs root: the load probes and loads programs.
 */
int oracle_btf_custom(const char *dir) {
	struct oracle_meta meta = {.case_name = "btf-custom", .commit = true, .version = true};
	struct json j;
	size_t i;

	json_init(&j, stdout);
	json_obj_begin(&j, NULL);
	oracle_meta(&j, &meta);
	if (custom_load_json(&j, dir))
		return 1;

	json_arr_begin(&j, "cases");
	for (i = 0; i < ORACLE_ARRAY_SIZE(custom_path_cases); i++) {
		if (custom_case_json(&j, dir, &custom_path_cases[i]))
			return 1;
	}
	json_arr_end(&j);
	json_obj_end(&j);
	fputc('\n', stdout);
	return 0;
}
