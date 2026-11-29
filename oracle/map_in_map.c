// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include "oracle.h"

#include "bpf.h"
#include "libbpf.h"

#include <linux/bpf.h>

#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define MIM_OBJECT "map_in_map.bpf.o"
#define MIM_BAD_INNER_OBJECT "map_in_map_bad_inner.bpf.o"

/* The values the inner maps hold for read_inner to copy into result. */
#define MIM_ARRAY_VALUE 0x1234
#define MIM_HASH_VALUE 0x5678
#define MIM_SET_VALUE 0x9abc

/* The objects whose map definitions libbpf refuses at open. */
static const char *const mim_errors[] = {
	"map_in_map_err_not_last.bpf.o",
	"map_in_map_err_hash.bpf.o",
	"map_in_map_err_value_size.bpf.o",
	"map_in_map_err_sized.bpf.o",
	"map_in_map_err_not_ptr.bpf.o",
	"map_in_map_err_inner_int.bpf.o",
	"map_in_map_err_prog_struct.bpf.o",
	"map_in_map_err_nested.bpf.o",
	"map_in_map_err_inner_untyped.bpf.o",
	"map_in_map_err_inner_pinned.bpf.o",
};

/* op_errno turns a libbpf return value into a positive errno, 0 for success. */
static int32_t op_errno(int ret) {
	return ret < 0 ? -ret : 0;
}

static struct bpf_object *open_object(const char *dir, const char *name, int *open_errno) {
	char path[PATH_MAX];
	struct bpf_object *obj;
	long err;

	snprintf(path, sizeof(path), "%s/%s", dir, name);
	oracle_warning_reset();
	obj         = bpf_object__open_file(path, NULL);
	err         = libbpf_get_error(obj);
	*open_errno = (int)-err;
	return err ? NULL : obj;
}

/*
 * map_def_json prints the definition of map after the open with the
 * accessors that do not need the map's object, which an inner map does not
 * have.
 */
static void map_def_json(struct json *j, const char *key, const struct bpf_map *map) {
	json_obj_begin_compact(j, key);
	json_str(j, "name", bpf_map__name(map));
	json_u32(j, "type", bpf_map__type(map));
	json_u32(j, "key_size", bpf_map__key_size(map));
	json_u32(j, "value_size", bpf_map__value_size(map));
	json_u32(j, "max_entries", bpf_map__max_entries(map));
	json_u32(j, "map_flags", bpf_map__map_flags(map));
	json_u32(j, "btf_key_type_id", bpf_map__btf_key_type_id(map));
	json_u32(j, "btf_value_type_id", bpf_map__btf_value_type_id(map));
	json_bool(j, "autocreate", bpf_map__autocreate(map));
	json_obj_end(j);
}

/*
 * inner_map prints what bpf_map__inner_map returns for map: the errno of a
 * refusal, or whether it has an inner map, and returns the inner map.
 */
static struct bpf_map *inner_map(struct json *j, struct bpf_map *map) {
	struct bpf_map *inner;

	errno = 0;
	inner = bpf_map__inner_map(map);
	json_s32(j, "inner_errno", inner ? 0 : errno);
	json_bool(j, "has_inner", inner != NULL);
	return inner;
}

/*
 * open_json prints each map of the open object obj, with the definition of
 * its inner map, the placeholder memfds the open made, and the errno of
 * bpf_map__set_inner_map_fd on a map that does not hold maps.
 */
static void open_json(struct json *j, struct bpf_object *obj) {
	struct bpf_map *map, *inner;

	json_obj_begin(j, "open");
	json_u32(j, "placeholders", (uint32_t)oracle_placeholder_count());
	json_arr_begin(j, "maps");
	bpf_object__for_each_map(map, obj) {
		json_obj_begin_compact(j, NULL);
		map_def_json(j, "def", map);
		inner = inner_map(j, map);
		if (inner)
			map_def_json(j, "inner", inner);
		json_obj_end(j);
	}
	json_arr_end(j);
	json_s32(j, "set_inner_errno", op_errno(bpf_map__set_inner_map_fd(bpf_object__find_map_by_name(obj, "result"), -1)));
	json_obj_end(j);
}

static int set_target_tgid(struct bpf_object *obj) {
	__u32 tgid = getpid();
	struct bpf_map *rodata;

	rodata = bpf_object__find_map_by_name(obj, ".rodata");
	if (!rodata)
		return -ENOENT;
	return bpf_map__set_initial_value(rodata, &tgid, sizeof(tgid));
}

/*
 * kernel_maps_json prints the kernel's info of each map of the loaded
 * object obj, and whether it still has an inner map.
 */
static int kernel_maps_json(struct json *j, struct bpf_object *obj) {
	struct bpf_map_info info;
	char name[BPF_OBJ_NAME_LEN];
	struct bpf_map *map;
	__u32 len;

	json_arr_begin(j, "maps");
	bpf_object__for_each_map(map, obj) {
		memset(&info, 0, sizeof(info));
		len = sizeof(info);
		if (bpf_map__autocreate(map) && bpf_map_get_info_by_fd(bpf_map__fd(map), &info, &len))
			return -errno;

		memcpy(name, info.name, sizeof(name) - 1);
		name[sizeof(name) - 1] = '\0';
		json_obj_begin_compact(j, NULL);
		json_str(j, "name", bpf_map__name(map));
		json_str(j, "kernel_name", name);
		json_u32(j, "type", info.type);
		json_u32(j, "key_size", info.key_size);
		json_u32(j, "value_size", info.value_size);
		json_u32(j, "max_entries", info.max_entries);
		json_u32(j, "map_flags", info.map_flags);
		json_u32(j, "btf_key_type_id", info.btf_key_type_id);
		json_u32(j, "btf_value_type_id", info.btf_value_type_id);
		inner_map(j, map);
		json_obj_end(j);
	}
	json_arr_end(j);
	return 0;
}

/*
 * new_inner creates an array of one element of value_size bytes whose first
 * four bytes are value, and returns its descriptor or a negative errno.
 */
static int new_inner(const char *name, __u32 value_size, __u32 value) {
	uint8_t data[8] = {0};
	__u32 key       = 0;
	int fd;

	fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, name, sizeof(key), value_size, 1, NULL);
	if (fd < 0)
		return fd;

	memcpy(data, &value, sizeof(value));
	if (bpf_map_update_elem(fd, &key, data, 0)) {
		close(fd);
		return -errno;
	}
	return fd;
}

/*
 * insert_json creates an inner array of value_size bytes holding value,
 * puts it in slot 0 of the map outer and prints the errno of the update
 * and whether a lookup of the slot returns the inner map's id. The inner
 * map's descriptor is closed; the outer map keeps the map.
 */
static void insert_json(struct json *j, const char *key, struct bpf_map *outer, __u32 value_size, __u32 value) {
	struct bpf_map_info info = {};
	__u32 len = sizeof(info), slot = 0, id = 0;
	int fd, err;

	json_obj_begin_compact(j, key);
	fd = new_inner("gobpfgo_inner", value_size, value);
	if (fd < 0) {
		json_s32(j, "create_errno", op_errno(fd));
		json_obj_end(j);
		return;
	}

	err = bpf_map__update_elem(outer, &slot, sizeof(slot), &fd, sizeof(fd), 0);
	json_s32(j, "update_errno", op_errno(err));
	if (!err && !bpf_map_get_info_by_fd(fd, &info, &len))
		json_bool(j, "lookup_is_inner", !bpf_map__lookup_elem(outer, &slot, sizeof(slot), &id, sizeof(id), 0) && id == info.id);
	close(fd);
	json_obj_end(j);
}

/*
 * run_json attaches read_inner, calls getppid once and prints the two
 * values it copied into result, 0 where it found no inner map.
 */
static int run_json(struct json *j, struct bpf_object *obj) {
	__u32 values[2] = {0, 0}, key;
	struct bpf_link *link;
	struct bpf_map *result;

	link = bpf_program__attach(bpf_object__find_program_by_name(obj, "read_inner"));
	if (!link)
		return -errno;

	getppid();
	bpf_link__destroy(link);
	result = bpf_object__find_map_by_name(obj, "result");
	for (key = 0; key < 2; key++) {
		if (bpf_map__lookup_elem(result, &key, sizeof(key), &values[key], sizeof(values[key]), 0))
			return -errno;
	}

	json_arr_begin_compact(j, "result");
	json_u32(j, NULL, values[0]);
	json_u32(j, NULL, values[1]);
	json_arr_end(j);
	return 0;
}

/*
 * load_json loads obj with read_inner limited to this process, prints the
 * load, the kernel's maps, the placeholders left and the errno of setting
 * an inner map descriptor on outer_array afterwards, then puts template
 * arrays in both outer maps, tries an array of 8-byte values that does not
 * match the template, and runs read_inner.
 */
static int load_json(struct json *j, struct bpf_object *obj) {
	struct bpf_map *outer_array = bpf_object__find_map_by_name(obj, "outer_array");
	struct bpf_map *outer_hash  = bpf_object__find_map_by_name(obj, "outer_hash");
	int err;

	json_obj_begin(j, "load");
	err = set_target_tgid(obj);
	err = err ?: bpf_object__load(obj);
	json_s32(j, "load_errno", op_errno(err));
	if (err)
		return err;

	json_u32(j, "placeholders", (uint32_t)oracle_placeholder_count());
	err = kernel_maps_json(j, obj);
	if (err)
		return err;

	json_s32(j, "set_inner_errno", op_errno(bpf_map__set_inner_map_fd(outer_array, -1)));
	insert_json(j, "array", outer_array, sizeof(__u32), MIM_ARRAY_VALUE);
	insert_json(j, "hash", outer_hash, sizeof(__u32), MIM_HASH_VALUE);
	insert_json(j, "mismatch", outer_array, sizeof(__u64), MIM_SET_VALUE);
	err = run_json(j, obj);
	json_obj_end(j);
	return err;
}

/*
 * map_in_map_json opens map_in_map.bpf.o, prints the open and loads it as
 * load_json describes.
 */
static int map_in_map_json(struct json *j, const char *dir) {
	struct bpf_object *obj;
	int open_errno, err;

	obj = open_object(dir, MIM_OBJECT, &open_errno);
	if (!obj) {
		fprintf(stderr, "open %s: %s\n", MIM_OBJECT, strerror(open_errno));
		return 1;
	}

	json_str(j, "object", MIM_OBJECT);
	open_json(j, obj);
	err = load_json(j, obj);
	bpf_object__close(obj);
	if (err)
		fprintf(stderr, "load %s: %s\n", MIM_OBJECT, strerror(-err));
	return err != 0;
}

/*
 * set_inner_json opens map_in_map.bpf.o again and gives outer_array an
 * array of one 8-byte value as its inner map with
 * bpf_map__set_inner_map_fd: it prints the placeholders before and after,
 * whether the inner map from the definition is left, and the errno of a
 * second call, then loads, puts an array of the set shape and one of the
 * definition's shape in outer_array, and runs read_inner.
 */
static int set_inner_json(struct json *j, const char *dir) {
	struct bpf_map *outer_array, *outer_hash;
	struct bpf_object *obj;
	int open_errno, fd, err;

	obj = open_object(dir, MIM_OBJECT, &open_errno);
	if (!obj)
		return -open_errno;

	outer_array = bpf_object__find_map_by_name(obj, "outer_array");
	outer_hash  = bpf_object__find_map_by_name(obj, "outer_hash");
	fd          = new_inner("gobpfgo_set", sizeof(__u64), 0);
	if (fd < 0) {
		bpf_object__close(obj);
		return fd;
	}

	json_obj_begin(j, "set_inner");
	json_u32(j, "placeholders_before", (uint32_t)oracle_placeholder_count());
	json_s32(j, "set_errno", op_errno(bpf_map__set_inner_map_fd(outer_array, fd)));
	json_u32(j, "placeholders_after", (uint32_t)oracle_placeholder_count());
	inner_map(j, outer_array);
	json_s32(j, "second_set_errno", op_errno(bpf_map__set_inner_map_fd(outer_array, fd)));
	err = set_target_tgid(obj);
	err = err ?: bpf_object__load(obj);
	json_s32(j, "load_errno", op_errno(err));
	close(fd);
	if (!err)
		err = kernel_maps_json(j, obj);
	if (!err) {
		insert_json(j, "template", outer_array, sizeof(__u32), MIM_ARRAY_VALUE);
		insert_json(j, "set_shape", outer_array, sizeof(__u64), MIM_SET_VALUE);
		insert_json(j, "hash", outer_hash, sizeof(__u32), MIM_HASH_VALUE);
		err = run_json(j, obj);
	}
	json_obj_end(j);
	bpf_object__close(obj);
	return err;
}

/*
 * unused_json loads map_in_map.bpf.o with outer_unused left out, and prints
 * the placeholders after the load, whether outer_unused keeps its inner
 * map, and the errno of bpf_map__set_inner_map_fd on it and the
 * placeholders after that.
 */
static int unused_json(struct json *j, const char *dir) {
	struct bpf_map *outer_unused;
	struct bpf_object *obj;
	int open_errno, err;

	obj = open_object(dir, MIM_OBJECT, &open_errno);
	if (!obj)
		return -open_errno;

	outer_unused = bpf_object__find_map_by_name(obj, "outer_unused");
	json_obj_begin(j, "unused");
	err = set_target_tgid(obj);
	err = err ?: bpf_map__set_autocreate(outer_unused, false);
	err = err ?: bpf_object__load(obj);
	json_s32(j, "load_errno", op_errno(err));
	json_u32(j, "placeholders", (uint32_t)oracle_placeholder_count());
	inner_map(j, outer_unused);
	json_s32(j, "set_inner_errno", op_errno(bpf_map__set_inner_map_fd(outer_unused, -1)));
	json_u32(j, "placeholders_after_set", (uint32_t)oracle_placeholder_count());
	json_obj_end(j);
	bpf_object__close(obj);
	return err;
}

/*
 * failed_json loads map_in_map_bad_inner.bpf.o, whose inner map the kernel
 * refuses, and prints the placeholders after the open and after the failed
 * load, the load errno and libbpf's first warning, whether the outer map
 * keeps its inner map, and the errno of bpf_map__set_inner_map_fd and the
 * placeholders after it.
 */
static int failed_json(struct json *j, const char *dir) {
	struct bpf_map *outer;
	struct bpf_object *obj;
	int open_errno;

	obj = open_object(dir, MIM_BAD_INNER_OBJECT, &open_errno);
	if (!obj)
		return -open_errno;

	outer = bpf_object__find_map_by_name(obj, "bad_outer");
	json_obj_begin(j, "failed");
	json_str(j, "object", MIM_BAD_INNER_OBJECT);
	json_u32(j, "open_placeholders", (uint32_t)oracle_placeholder_count());
	oracle_warning_reset();
	json_s32(j, "load_errno", op_errno(bpf_object__load(obj)));
	json_str(j, "load_warning", oracle_first_warning());
	json_u32(j, "placeholders", (uint32_t)oracle_placeholder_count());
	inner_map(j, outer);
	json_s32(j, "set_inner_errno", op_errno(bpf_map__set_inner_map_fd(outer, -1)));
	json_u32(j, "placeholders_after_set", (uint32_t)oracle_placeholder_count());
	json_obj_end(j);
	bpf_object__close(obj);
	return 0;
}

/* error_json opens name and prints the open errno and libbpf's first warning. */
static void error_json(struct json *j, const char *dir, const char *name) {
	struct bpf_object *obj;
	int open_errno;

	obj = open_object(dir, name, &open_errno);
	json_obj_begin_compact(j, NULL);
	json_str(j, "object", name);
	json_s32(j, "open_errno", open_errno);
	json_str(j, "open_warning", obj ? "" : oracle_first_warning());
	json_obj_end(j);
	bpf_object__close(obj);
}

/*
 * oracle_map_in_map prints how libbpf handles maps of maps for the objects
 * in the progs directory dir: the open, load and run of map_in_map.bpf.o,
 * an inner map set with bpf_map__set_inner_map_fd, a map of maps left out
 * of the load, a load that fails creating an inner map, and the refused
 * definitions. It needs root: it loads, creates maps and attaches.
 */
int oracle_map_in_map(const char *dir) {
	struct oracle_meta meta = {.case_name = "map-in-map", .commit = true, .version = true};
	libbpf_print_fn_t old_print;
	struct json j;
	int err;
	size_t i;

	old_print = libbpf_set_print(oracle_capture_warning);
	json_init(&j, stdout);
	json_obj_begin(&j, NULL);
	oracle_meta(&j, &meta);
	err = map_in_map_json(&j, dir);
	err = err ?: set_inner_json(&j, dir);
	err = err ?: unused_json(&j, dir);
	err = err ?: failed_json(&j, dir);
	if (!err) {
		json_arr_begin(&j, "errors");
		for (i = 0; i < ORACLE_ARRAY_SIZE(mim_errors); i++)
			error_json(&j, dir, mim_errors[i]);
		json_arr_end(&j);
		json_obj_end(&j);
		fputc('\n', stdout);
	}
	libbpf_set_print(old_print);
	if (err)
		fprintf(stderr, "map-in-map: %s\n", strerror(err < 0 ? -err : EINVAL));
	return err != 0;
}
