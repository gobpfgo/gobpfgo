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

#define MC_OBJECT "map_calls.bpf.o"
#define MC_STRUCT_OPS_OBJECT "struct_ops.bpf.o"

/* The maps of MC_OBJECT the size cases resize, and its .rodata map. */
#define MC_ARRAY "counts"
#define MC_RINGBUF "events"
#define MC_RODATA ".rodata"

/* The programs of MC_OBJECT: one reads .rodata, two do not. */
#define MC_RODATA_PROG "xdp_rodata"
#define MC_PLAIN_PROG "xdp_plain"
#define MC_MANUAL_PROG "xdp_manual"

/* The most map ids the bind cases read from a program. */
#define MC_MAX_MAP_IDS 8

/* The entries of the array bpf_map__reuse_fd gives MC_ARRAY. */
#define MC_REUSE_ENTRIES 8

/* op_errno turns a libbpf return value into a positive errno, 0 for success. */
static int32_t op_errno(int ret) {
	return ret < 0 ? -ret : 0;
}

/* open_object opens name from the progs directory dir. */
static struct bpf_object *open_object(const char *dir, const char *name) {
	char path[PATH_MAX];

	snprintf(path, sizeof(path), "%s/%s", dir, name);
	return bpf_object__open_file(path, NULL);
}

static struct bpf_map *find_map(struct bpf_object *obj, const char *name) {
	return bpf_object__find_map_by_name(obj, name);
}

static struct bpf_program *find_prog(struct bpf_object *obj, const char *name) {
	return bpf_object__find_program_by_name(obj, name);
}

/* maps_json prints, under key, each map of obj by name with its max_entries. */
static void maps_json(struct json *j, const char *key, struct bpf_object *obj) {
	struct bpf_map *map;

	json_obj_begin_compact(j, key);
	bpf_object__for_each_map(map, obj) json_u32(j, bpf_map__name(map), bpf_map__max_entries(map));
	json_obj_end(j);
}

/*
 * The sizes the size case sets before the prepare, in order: the array,
 * then ring buffer sizes that are a power-of-2 multiple of the page size,
 * 0, a multiple that is not a power of 2, one below a page, one no such
 * multiple in 32 bits holds and, last, the declared size again.
 */
static const struct mc_set {
	const char *map;
	__u32 value;
} mc_sets[] = {
	{MC_ARRAY, 16},
	{MC_RINGBUF, 16384},
	{MC_RINGBUF, 0},
	{MC_RINGBUF, 12288},
	{MC_RINGBUF, 3},
	{MC_RINGBUF, 0xffffffff},
	{MC_RINGBUF, 5000},
};

/*
 * set_json prints, under key, the map's name, the value set, the errno of
 * bpf_map__set_max_entries and the max_entries it leaves.
 */
static void set_json(struct json *j, const char *key, struct bpf_map *map, __u32 value) {
	json_obj_begin_compact(j, key);
	json_str(j, "map", bpf_map__name(map));
	json_u32(j, "value", value);
	json_s32(j, "errno", op_errno(bpf_map__set_max_entries(map, value)));
	json_u32(j, "max_entries", bpf_map__max_entries(map));
	json_obj_end(j);
}

/* kernel_max_entries returns the max_entries the kernel reports for map, or 0. */
static __u32 kernel_max_entries(struct bpf_map *map) {
	struct bpf_map_info info = {};
	__u32 len                = sizeof(info);

	if (bpf_map_get_info_by_fd(bpf_map__fd(map), &info, &len))
		return 0;
	return info.max_entries;
}

/*
 * size_case_json opens MC_OBJECT, prints the page size and the maps' sizes,
 * runs the sets of mc_sets, prepares, sets both maps again, prints the
 * sizes the kernel created, loads and sets once more.
 */
static int size_case_json(struct json *j, const char *dir) {
	struct bpf_object *obj;
	size_t i;

	obj = open_object(dir, MC_OBJECT);
	if (!obj)
		return -errno;

	json_obj_begin(j, "max_entries");
	json_str(j, "object", MC_OBJECT);
	json_u32(j, "page_size", sysconf(_SC_PAGE_SIZE));
	maps_json(j, "open", obj);
	json_arr_begin(j, "sets");
	for (i = 0; i < ORACLE_ARRAY_SIZE(mc_sets); i++)
		set_json(j, NULL, find_map(obj, mc_sets[i].map), mc_sets[i].value);
	json_arr_end(j);
	json_s32(j, "prepare_errno", op_errno(bpf_object__prepare(obj)));
	set_json(j, "prepared_array", find_map(obj, MC_ARRAY), 32);
	set_json(j, "prepared_ringbuf", find_map(obj, MC_RINGBUF), 4096);
	json_obj_begin_compact(j, "kernel");
	json_u32(j, MC_ARRAY, kernel_max_entries(find_map(obj, MC_ARRAY)));
	json_u32(j, MC_RINGBUF, kernel_max_entries(find_map(obj, MC_RINGBUF)));
	json_obj_end(j);
	json_s32(j, "load_errno", op_errno(bpf_object__load(obj)));
	set_json(j, "loaded_array", find_map(obj, MC_ARRAY), 64);
	json_obj_end(j);
	bpf_object__close(obj);
	return 0;
}

/*
 * reuse_case_json gives MC_ARRAY an array of MC_REUSE_ENTRIES entries with
 * bpf_map__reuse_fd and prints the reuse errno, the name and max_entries
 * the reuse took from the array and the set that follows.
 */
static int reuse_case_json(struct json *j, const char *dir) {
	struct bpf_object *obj;
	struct bpf_map *map;
	int fd;

	fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, "mc_reuse", sizeof(__u32), sizeof(__u64), MC_REUSE_ENTRIES, NULL);
	if (fd < 0)
		return -errno;

	obj = open_object(dir, MC_OBJECT);
	if (!obj) {
		close(fd);
		return -errno;
	}

	map = find_map(obj, MC_ARRAY);
	json_obj_begin(j, "reuse");
	json_s32(j, "reuse_errno", op_errno(bpf_map__reuse_fd(map, fd)));
	json_str(j, "name", bpf_map__name(map));
	json_u32(j, "max_entries", bpf_map__max_entries(map));
	set_json(j, "set", map, 16);
	json_obj_end(j);
	bpf_object__close(obj);
	close(fd);
	return 0;
}

/*
 * autoattach_json prints, under key, each map of name from dir with its
 * autoattach flag after the open, the errno of turning it off and the flag
 * after that.
 */
static int autoattach_json(struct json *j, const char *key, const char *dir, const char *name) {
	struct bpf_object *obj;
	struct bpf_map *map;

	obj = open_object(dir, name);
	if (!obj)
		return -errno;

	json_obj_begin(j, key);
	json_str(j, "object", name);
	json_arr_begin(j, "maps");
	bpf_object__for_each_map(map, obj) {
		json_obj_begin_compact(j, NULL);
		json_str(j, "name", bpf_map__name(map));
		json_bool(j, "autoattach", bpf_map__autoattach(map));
		json_s32(j, "set_errno", op_errno(bpf_map__set_autoattach(map, false)));
		json_bool(j, "after_set", bpf_map__autoattach(map));
		json_obj_end(j);
	}
	json_arr_end(j);
	json_obj_end(j);
	bpf_object__close(obj);
	return 0;
}

/* map_name_by_id copies the kernel name of the map with id into name. */
static void map_name_by_id(__u32 id, char name[BPF_OBJ_NAME_LEN]) {
	struct bpf_map_info info = {};
	__u32 len                = sizeof(info);
	int fd;

	name[0] = '\0';
	fd      = bpf_map_get_fd_by_id(id);
	if (fd < 0)
		return;
	if (!bpf_map_get_info_by_fd(fd, &info, &len))
		memcpy(name, info.name, BPF_OBJ_NAME_LEN);
	close(fd);
}

/*
 * prog_maps_json prints, under key, the kernel names of the maps the
 * kernel lists for prog, in the kernel's order, or nothing for a program
 * without a descriptor.
 */
static void prog_maps_json(struct json *j, const char *key, struct bpf_program *prog) {
	__u32 ids[MC_MAX_MAP_IDS]   = {};
	struct bpf_prog_info info   = {.nr_map_ids = MC_MAX_MAP_IDS, .map_ids = (__u64)(uintptr_t)ids};
	__u32 len                   = sizeof(info), i;
	char name[BPF_OBJ_NAME_LEN] = "";

	json_arr_begin_compact(j, key);
	if (bpf_program__fd(prog) >= 0 && !bpf_prog_get_info_by_fd(bpf_program__fd(prog), &info, &len)) {
		for (i = 0; i < info.nr_map_ids && i < MC_MAX_MAP_IDS; i++) {
			map_name_by_id(ids[i], name);
			json_str(j, NULL, name);
		}
	}
	json_arr_end(j);
}

/*
 * bind_maps_json prints the load's errno and the maps of xdp_rodata and
 * xdp_plain, then the errno of bpf_program__load(xdp_manual) and its maps,
 * each with the first warning libbpf printed during it.
 */
static void bind_maps_json(struct json *j, struct bpf_object *obj) {
	oracle_warning_reset();
	json_s32(j, "load_errno", op_errno(bpf_object__load(obj)));
	json_str(j, "load_warning", oracle_first_warning());
	prog_maps_json(j, MC_RODATA_PROG, find_prog(obj, MC_RODATA_PROG));
	prog_maps_json(j, MC_PLAIN_PROG, find_prog(obj, MC_PLAIN_PROG));
	oracle_warning_reset();
	json_s32(j, "manual_load_errno", op_errno(bpf_program__load(find_prog(obj, MC_MANUAL_PROG))));
	json_str(j, "manual_load_warning", oracle_first_warning());
	prog_maps_json(j, MC_MANUAL_PROG, find_prog(obj, MC_MANUAL_PROG));
}

/*
 * bind_case_json loads MC_OBJECT as it is, and again with its .rodata map
 * not created and xdp_rodata, which reads it, not loaded, so the bind of
 * every program fails with the kernel's errno for a descriptor that is not
 * a map, and prints bind_maps_json for each.
 */
static int bind_case_json(struct json *j, const char *dir) {
	struct bpf_object *obj;

	obj = open_object(dir, MC_OBJECT);
	if (!obj)
		return -errno;

	json_obj_begin(j, "bind");
	bind_maps_json(j, obj);
	json_obj_end(j);
	bpf_object__close(obj);

	obj = open_object(dir, MC_OBJECT);
	if (!obj)
		return -errno;

	json_obj_begin(j, "bind_refused");
	json_s32(j, "autocreate_errno", op_errno(bpf_map__set_autocreate(find_map(obj, MC_RODATA), false)));
	json_s32(j, "autoload_errno", op_errno(bpf_program__set_autoload(find_prog(obj, MC_RODATA_PROG), false)));
	bind_maps_json(j, obj);
	json_obj_end(j);
	bpf_object__close(obj);
	return 0;
}

/*
 * oracle_map_calls prints, for the objects of the progs directory dir, what
 * bpf_map__set_max_entries does before and after the prepare and the load,
 * on a ring buffer and after bpf_map__reuse_fd; the autoattach flag and its
 * setter on every map of map_calls.bpf.o and struct_ops.bpf.o; and the
 * maps the kernel lists for each program after the load binds .rodata to
 * it, and when the bind fails. It needs root: it prepares and loads.
 */
int oracle_map_calls(const char *dir) {
	struct oracle_meta meta = {.case_name = "map-calls", .commit = true, .version = true};
	libbpf_print_fn_t old_print;
	struct json j;
	int err;

	old_print = libbpf_set_print(oracle_capture_warning);
	json_init(&j, stdout);
	json_obj_begin(&j, NULL);
	oracle_meta(&j, &meta);
	err = size_case_json(&j, dir);
	err = err ?: reuse_case_json(&j, dir);
	err = err ?: autoattach_json(&j, "autoattach", dir, MC_OBJECT);
	err = err ?: autoattach_json(&j, "autoattach_struct_ops", dir, MC_STRUCT_OPS_OBJECT);
	err = err ?: bind_case_json(&j, dir);
	libbpf_set_print(old_print);
	if (!err) {
		json_obj_end(&j);
		fputc('\n', stdout);
	}
	if (err)
		fprintf(stderr, "map-calls: %s\n", strerror(err < 0 ? -err : EINVAL));
	return err != 0;
}
