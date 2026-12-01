// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#define _GNU_SOURCE

#include "oracle.h"

#include "bpf.h"
#include "btf.h"
#include "libbpf.h"

#include <linux/bpf.h>

#include <errno.h>
#include <ftw.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MA_PIN_OBJECT "map_pin.bpf.o"
#define MA_MISMATCH_OBJECT "map_pin_mismatch.bpf.o"
#define MA_ATTRS_OBJECT "map_attrs.bpf.o"

/* The scenario prints every path under its pin root with this prefix. */
#define MA_ROOT_TAG "<root>"

/* The value the first load stores in pinned[0] before count_pinned runs. */
#define MA_PINNED_START 0x1000

/* The map_extra set on bloom_ulong, and that of the bloom filter reused. */
#define MA_SET_EXTRA 7
#define MA_REUSED_EXTRA 9

/* A NUMA node no test machine has online. */
#define MA_OFFLINE_NODE 255

/* bloom's own map_extra, and another one. */
#define MA_BLOOM_EXTRA 3
#define MA_OTHER_EXTRA 4

/* The maps of map_attrs.bpf.o, so a case can leave all but one out. */
static const char *const ma_attrs_maps[] = {"numa", "numa_far", "bloom", "bloom_ulong", "far_arena"};

/* The objects whose map definitions libbpf refuses at open. */
static const char *const ma_errors[] = {
	"map_attrs_err_pinning_value.bpf.o",
	"map_attrs_err_numa_ulong.bpf.o",
	"map_attrs_err_extra_int.bpf.o",
	"map_attrs_err_extra_pair.bpf.o",
	"map_attrs_err_extra_ptr.bpf.o",
};

/* The pin root's template, which mkdtemp fills in. */
#define MA_ROOT_TEMPLATE "/sys/fs/bpf/gobpfgo-oracle-XXXXXX"

/* A pin root outside bpffs, printed as MA_TMP_TAG. */
#define MA_TMP_TEMPLATE "/tmp/gobpfgo-oracle-XXXXXX"
#define MA_TMP_TAG "<tmp>"

/*
 * The progs directory and the pin root every case uses, and the kernel id
 * of the map the first load pinned.
 */
struct ma_env {
	const char *dir;
	char root[sizeof(MA_ROOT_TEMPLATE)];
	__u32 pinned_id;
};

/* op_errno turns a libbpf return value into a positive errno, 0 for success. */
static int32_t op_errno(int ret) {
	return ret < 0 ? -ret : 0;
}

/*
 * tag_text prints text, a path or a message, into buf with the first
 * occurrence of dir replaced by tag, so the output does not depend on a
 * temporary directory's name, and returns buf. Text without dir is copied,
 * and NULL becomes "".
 */
static const char *tag_text(const char *text, const char *dir, const char *tag, char *buf, size_t size) {
	const char *found;

	if (!text)
		text = "";
	found = strstr(text, dir);
	if (found)
		snprintf(buf, size, "%.*s%s%s", (int)(found - text), text, tag, found + strlen(dir));
	else
		snprintf(buf, size, "%s", text);
	return buf;
}

/* root_path prints text with the pin root replaced by MA_ROOT_TAG. */
static const char *root_path(const struct ma_env *env, const char *text, char *buf, size_t size) {
	return tag_text(text, env->root, MA_ROOT_TAG, buf, size);
}

/* root_str prints path under key as root_path gives it. */
static void root_str(struct json *j, const struct ma_env *env, const char *key, const char *path) {
	char buf[PATH_MAX + sizeof(MA_ROOT_TAG)];

	json_str(j, key, root_path(env, path, buf, sizeof(buf)));
}

/*
 * open_object opens name from the progs directory with the pin root as
 * pin_root_path when pin is set, or with no options, and stores the errno
 * of a refusal in open_errno.
 */
static struct bpf_object *open_object(const struct ma_env *env, const char *name, bool pin, int *open_errno) {
	LIBBPF_OPTS(bpf_object_open_opts, opts, .pin_root_path = env->root);
	char path[PATH_MAX];
	struct bpf_object *obj;
	long err;

	snprintf(path, sizeof(path), "%s/%s", env->dir, name);
	oracle_warning_reset();
	obj         = bpf_object__open_file(path, pin ? &opts : NULL);
	err         = libbpf_get_error(obj);
	*open_errno = (int)-err;
	return err ? NULL : obj;
}

/*
 * map_pins_json prints, for each map of obj, its pin path, whether it
 * reports pinned and whether something is pinned at its path.
 */
static void map_pins_json(struct json *j, const struct ma_env *env, struct bpf_object *obj) {
	const char *path;
	struct bpf_map *map;

	json_arr_begin(j, "maps");
	bpf_object__for_each_map(map, obj) {
		path = bpf_map__pin_path(map);
		json_obj_begin_compact(j, NULL);
		json_str(j, "name", bpf_map__name(map));
		root_str(j, env, "pin_path", path);
		json_bool(j, "is_pinned", bpf_map__is_pinned(map));
		json_bool(j, "pin_exists", path && access(path, F_OK) == 0);
		json_obj_end(j);
	}
	json_arr_end(j);
}

/* map_attrs_json prints the definition, NUMA node and map_extra of map. */
static void map_attrs_json(struct json *j, const char *key, const struct bpf_map *map) {
	json_obj_begin_compact(j, key);
	json_str(j, "name", bpf_map__name(map));
	json_u32(j, "type", bpf_map__type(map));
	json_u32(j, "key_size", bpf_map__key_size(map));
	json_u32(j, "value_size", bpf_map__value_size(map));
	json_u32(j, "max_entries", bpf_map__max_entries(map));
	json_u32(j, "map_flags", bpf_map__map_flags(map));
	json_u32(j, "numa_node", bpf_map__numa_node(map));
	json_u64(j, "map_extra", bpf_map__map_extra(map));
	json_obj_end(j);
}

/* map_id returns the kernel id of the created map, or 0. */
static __u32 map_id(const struct bpf_map *map) {
	struct bpf_map_info info = {};
	__u32 len                = sizeof(info);

	if (bpf_map_get_info_by_fd(bpf_map__fd(map), &info, &len))
		return 0;
	return info.id;
}

static int set_target_tgid(struct bpf_object *obj) {
	__u32 tgid = getpid();
	struct bpf_map *rodata;

	rodata = bpf_object__find_map_by_name(obj, ".rodata");
	if (!rodata)
		return -ENOENT;
	return bpf_map__set_initial_value(rodata, &tgid, sizeof(tgid));
}

/* read_pinned stores pinned[0] of obj in value. */
static int read_pinned(struct bpf_object *obj, __u64 *value) {
	struct bpf_map *pinned = bpf_object__find_map_by_name(obj, "pinned");
	__u32 key              = 0;

	return bpf_map__lookup_elem(pinned, &key, sizeof(key), value, sizeof(*value), 0);
}

/*
 * run_count attaches count_pinned, calls getppid once and prints pinned[0]
 * after it under key.
 */
static int run_count(struct json *j, struct bpf_object *obj, const char *key) {
	struct bpf_link *link;
	__u64 value;
	int err;

	link = bpf_program__attach(bpf_object__find_program_by_name(obj, "count_pinned"));
	if (!link)
		return -errno;

	getppid();
	bpf_link__destroy(link);
	err = read_pinned(obj, &value);
	if (!err)
		json_u64(j, key, value);
	return err;
}

/*
 * load_pin_object opens map_pin.bpf.o under the pin root, limits
 * count_pinned to this process, loads it and prints the load errno.
 */
static struct bpf_object *load_pin_object(struct json *j, const struct ma_env *env, int *err) {
	struct bpf_object *obj;
	int open_errno;

	obj = open_object(env, MA_PIN_OBJECT, true, &open_errno);
	if (!obj) {
		*err = -open_errno;
		return NULL;
	}
	*err = set_target_tgid(obj);
	*err = *err ?: bpf_object__load(obj);
	json_s32(j, "load_errno", op_errno(*err));
	return obj;
}

/*
 * first_json loads map_pin.bpf.o under the empty pin root, which creates
 * pinned and pins it, and prints the pins, the EBUSY of the map_extra and
 * NUMA node setters after the load, and pinned[0] after count_pinned ran
 * once on MA_PINNED_START. It records pinned's kernel id; the map stays
 * pinned after the close.
 */
static int first_json(struct json *j, struct ma_env *env) {
	__u64 start = MA_PINNED_START;
	struct bpf_map *pinned;
	struct bpf_object *obj;
	__u32 key = 0;
	int err;

	json_obj_begin(j, "first");
	obj = load_pin_object(j, env, &err);
	if (!err) {
		pinned         = bpf_object__find_map_by_name(obj, "pinned");
		env->pinned_id = map_id(pinned);
		map_pins_json(j, env, obj);
		json_s32(j, "set_map_extra_errno", op_errno(bpf_map__set_map_extra(pinned, 1)));
		json_s32(j, "set_numa_node_errno", op_errno(bpf_map__set_numa_node(pinned, 1)));
		err = bpf_map__update_elem(pinned, &key, sizeof(key), &start, sizeof(start), 0);
		err = err ?: run_count(j, obj, "count");
	}
	json_obj_end(j);
	bpf_object__close(obj);
	return err;
}

/*
 * reuse_json loads map_pin.bpf.o again under the same pin root, which takes
 * the map the first load pinned, and prints the pins, pinned's definition
 * after the load, whether it is the first load's kernel map, its element 0
 * and that value after count_pinned ran once more.
 */
static int reuse_json(struct json *j, const struct ma_env *env) {
	struct bpf_map *pinned;
	struct bpf_object *obj;
	__u64 value;
	int err;

	json_obj_begin(j, "reuse");
	obj = load_pin_object(j, env, &err);
	if (!err) {
		pinned = bpf_object__find_map_by_name(obj, "pinned");
		map_pins_json(j, env, obj);
		map_attrs_json(j, "pinned", pinned);
		json_bool(j, "same_map", map_id(pinned) == env->pinned_id);
		err = read_pinned(obj, &value);
		if (!err)
			json_u64(j, "count", value);
		err = err ?: run_count(j, obj, "count_after_run");
	}
	json_obj_end(j);
	bpf_object__close(obj);
	return err;
}

/* warning_json prints libbpf's first warning under key with root as <root>. */
static void warning_json(struct json *j, const struct ma_env *env, const char *key) {
	char warning[PATH_MAX + 128];

	json_str(j, key, root_path(env, oracle_first_warning(), warning, sizeof(warning)));
}

/*
 * mismatch_json loads map_pin_mismatch.bpf.o under the same pin root: it
 * creates and pins fresh, then refuses the map pinned as pinned, whose
 * definition differs. It prints the load errno, libbpf's first warning and
 * the pins after the failed load.
 */
static int mismatch_json(struct json *j, const struct ma_env *env) {
	struct bpf_object *obj;
	int open_errno;

	obj = open_object(env, MA_MISMATCH_OBJECT, true, &open_errno);
	if (!obj)
		return -open_errno;

	json_obj_begin(j, "mismatch");
	json_str(j, "object", MA_MISMATCH_OBJECT);
	oracle_warning_reset();
	json_s32(j, "load_errno", op_errno(bpf_object__load(obj)));
	warning_json(j, env, "load_warning");
	map_pins_json(j, env, obj);
	json_obj_end(j);
	bpf_object__close(obj);
	return 0;
}

/*
 * reused_mismatch_json pins an array of fresh's definition at <root>/fresh
 * and loads map_pin_mismatch.bpf.o again: the load takes that array as
 * fresh, then refuses pinned. It prints the load errno, libbpf's first
 * warning and the pins after the failed load, where fresh keeps its pin
 * because the load reused it.
 */
static int reused_mismatch_json(struct json *j, const struct ma_env *env) {
	char path[PATH_MAX];
	struct bpf_object *obj;
	int open_errno, fd, err;

	snprintf(path, sizeof(path), "%s/fresh", env->root);
	fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, "fresh", sizeof(__u32), sizeof(__u64), 1, NULL);
	if (fd < 0)
		return fd;
	err = bpf_obj_pin(fd, path);
	close(fd);
	if (err)
		return err;

	obj = open_object(env, MA_MISMATCH_OBJECT, true, &open_errno);
	if (!obj)
		return -open_errno;

	json_obj_begin(j, "reused_mismatch");
	oracle_warning_reset();
	json_s32(j, "load_errno", op_errno(bpf_object__load(obj)));
	warning_json(j, env, "load_warning");
	map_pins_json(j, env, obj);
	json_obj_end(j);
	bpf_object__close(obj);
	return 0;
}

/*
 * pin_maps_json pins the maps of the loaded obj with bpf_object__pin_maps,
 * first with their own pin paths and then under <root>/all, where unpinned,
 * which has a pin path of its own, refuses the path after plain was pinned
 * there, and prints both errnos and the pins after each.
 */
static void pin_maps_json(struct json *j, const struct ma_env *env, struct bpf_object *obj) {
	char all[PATH_MAX];

	snprintf(all, sizeof(all), "%s/all", env->root);
	json_obj_begin(j, "pin_maps");
	json_s32(j, "own_errno", op_errno(bpf_object__pin_maps(obj, NULL)));
	map_pins_json(j, env, obj);
	json_s32(j, "all_errno", op_errno(bpf_object__pin_maps(obj, all)));
	json_obj_begin(j, "after_all");
	map_pins_json(j, env, obj);
	json_obj_end(j);
	json_obj_end(j);
}

/*
 * set_pin_path_json opens map_pin.bpf.o under the same pin root, clears
 * pinned's pin path and gives unpinned <root>/unpinned_custom, then loads
 * it and prints the pins and whether pinned is the first load's map, and
 * pins the maps as pin_maps_json describes.
 */
static int set_pin_path_json(struct json *j, const struct ma_env *env) {
	char custom[PATH_MAX];
	struct bpf_object *obj;
	int open_errno, err;

	obj = open_object(env, MA_PIN_OBJECT, true, &open_errno);
	if (!obj)
		return -open_errno;

	snprintf(custom, sizeof(custom), "%s/unpinned_custom", env->root);
	json_obj_begin(j, "set_pin_path");
	err = bpf_map__set_pin_path(bpf_object__find_map_by_name(obj, "pinned"), NULL);
	err = err ?: bpf_map__set_pin_path(bpf_object__find_map_by_name(obj, "unpinned"), custom);
	err = err ?: set_target_tgid(obj);
	err = err ?: bpf_object__load(obj);
	json_s32(j, "load_errno", op_errno(err));
	if (!err) {
		map_pins_json(j, env, obj);
		json_bool(j, "same_map", map_id(bpf_object__find_map_by_name(obj, "pinned")) == env->pinned_id);
		pin_maps_json(j, env, obj);
	}
	json_obj_end(j);
	bpf_object__close(obj);
	return err;
}

/*
 * not_bpffs_json loads map_pin.bpf.o with a new directory under /tmp as its
 * pin root, which is not on bpffs: the load creates pinned and fails to pin
 * it. It prints the load errno, libbpf's first warning with the directory
 * as MA_TMP_TAG and whether pinned reports pinned, then removes the
 * directory.
 */
static int not_bpffs_json(struct json *j, const struct ma_env *env) {
	char tmp[sizeof(MA_TMP_TEMPLATE)], path[PATH_MAX], warning[PATH_MAX + 128];
	LIBBPF_OPTS(bpf_object_open_opts, opts, .pin_root_path = tmp);
	struct bpf_object *obj;
	int err;

	snprintf(tmp, sizeof(tmp), "%s", MA_TMP_TEMPLATE);
	if (!mkdtemp(tmp))
		return -errno;

	snprintf(path, sizeof(path), "%s/%s", env->dir, MA_PIN_OBJECT);
	obj = bpf_object__open_file(path, &opts);
	err = (int)libbpf_get_error(obj);
	err = err ?: set_target_tgid(obj);
	if (!err) {
		json_obj_begin(j, "not_bpffs");
		oracle_warning_reset();
		json_s32(j, "load_errno", op_errno(bpf_object__load(obj)));
		json_str(j, "load_warning", tag_text(oracle_first_warning(), tmp, MA_TMP_TAG, warning, sizeof(warning)));
		json_bool(j, "is_pinned", bpf_map__is_pinned(bpf_object__find_map_by_name(obj, "pinned")));
		json_obj_end(j);
	}
	if (!libbpf_get_error(obj))
		bpf_object__close(obj);
	rmdir(tmp);
	return err;
}

/* keep_only turns autocreate off for every map of map_attrs.bpf.o but keep. */
static int keep_only(struct bpf_object *obj, const char *keep) {
	int err = 0;
	size_t i;

	for (i = 0; i < ORACLE_ARRAY_SIZE(ma_attrs_maps) && !err; i++) {
		if (strcmp(ma_attrs_maps[i], keep) != 0)
			err = bpf_map__set_autocreate(bpf_object__find_map_by_name(obj, ma_attrs_maps[i]), false);
	}
	return err;
}

/* object_btf_id returns the kernel id of obj's loaded BTF, or 0. */
static __u32 object_btf_id(const struct bpf_object *obj) {
	struct bpf_btf_info info = {};
	__u32 len                = sizeof(info);
	struct btf *btf          = bpf_object__btf(obj);

	if (!btf || btf__fd(btf) < 0 || bpf_btf_get_info_by_fd(btf__fd(btf), &info, &len))
		return 0;
	return info.id;
}

/*
 * kernel_map_json prints what bpf_map_get_info_by_fd reported in info for
 * map: every scalar field of struct bpf_map_info but the ids, which change
 * from run to run, and, instead of the map's BTF id, whether it is btf_id,
 * the id of the object's BTF.
 */
static void kernel_map_json(struct json *j, const struct bpf_map *map, const struct bpf_map_info *info, __u32 btf_id) {
	json_obj_begin_compact(j, NULL);
	json_str(j, "name", bpf_map__name(map));
	json_u32(j, "type", info->type);
	json_u32(j, "key_size", info->key_size);
	json_u32(j, "value_size", info->value_size);
	json_u32(j, "max_entries", info->max_entries);
	json_u32(j, "map_flags", info->map_flags);
	json_str(j, "kernel_name", info->name);
	json_u32(j, "ifindex", info->ifindex);
	json_u32(j, "btf_vmlinux_value_type_id", info->btf_vmlinux_value_type_id);
	json_u64(j, "netns_dev", info->netns_dev);
	json_u64(j, "netns_ino", info->netns_ino);
	json_bool(j, "object_btf", info->btf_id != 0 && info->btf_id == btf_id);
	json_u32(j, "btf_key_type_id", info->btf_key_type_id);
	json_u32(j, "btf_value_type_id", info->btf_value_type_id);
	json_u32(j, "btf_vmlinux_id", info->btf_vmlinux_id);
	json_u64(j, "map_extra", info->map_extra);
	json_obj_end(j);
}

/*
 * kernel_maps_json prints the kernel's info of each map of the loaded obj
 * that the load created.
 */
static int kernel_maps_json(struct json *j, struct bpf_object *obj) {
	__u32 btf_id = object_btf_id(obj);
	struct bpf_map_info info;
	struct bpf_map *map;
	__u32 len;

	json_arr_begin(j, "kernel_maps");
	bpf_object__for_each_map(map, obj) {
		if (!bpf_map__autocreate(map))
			continue;

		memset(&info, 0, sizeof(info));
		len = sizeof(info);
		if (bpf_map_get_info_by_fd(bpf_map__fd(map), &info, &len))
			return -errno;

		kernel_map_json(j, map, &info, btf_id);
	}
	json_arr_end(j);
	return 0;
}

/*
 * attrs_json opens map_attrs.bpf.o, leaves far_arena out, sets bloom_ulong's
 * map_extra to MA_SET_EXTRA and loads it. It prints the set's errno, the
 * maps' definitions before the load, the load errno, the kernel's maps and
 * the EBUSY of both setters after the load.
 */
static int attrs_json(struct json *j, const struct ma_env *env) {
	struct bpf_object *obj;
	struct bpf_map *map;
	int open_errno, err;

	obj = open_object(env, MA_ATTRS_OBJECT, false, &open_errno);
	if (!obj)
		return -open_errno;

	json_obj_begin(j, "attrs");
	err = bpf_map__set_autocreate(bpf_object__find_map_by_name(obj, "far_arena"), false);
	json_s32(j, "set_map_extra_errno", op_errno(bpf_map__set_map_extra(bpf_object__find_map_by_name(obj, "bloom_ulong"), MA_SET_EXTRA)));
	json_arr_begin(j, "maps");
	bpf_object__for_each_map(map, obj) {
		map_attrs_json(j, NULL, map);
	}
	json_arr_end(j);
	err = err ?: bpf_object__load(obj);
	json_s32(j, "load_errno", op_errno(err));
	err = err ?: kernel_maps_json(j, obj);
	if (!err) {
		json_s32(j, "set_map_extra_after_errno", op_errno(bpf_map__set_map_extra(bpf_object__find_map_by_name(obj, "bloom"), 1)));
		json_s32(j, "set_numa_node_after_errno", op_errno(bpf_map__set_numa_node(bpf_object__find_map_by_name(obj, "numa"), 1)));
	}
	json_obj_end(j);
	bpf_object__close(obj);
	return err;
}

/*
 * reuse_fd_json opens map_attrs.bpf.o, gives bloom a new bloom filter with
 * map_extra MA_REUSED_EXTRA through bpf_map__reuse_fd and prints the reuse
 * errno, bloom's map_extra after it and the EBUSY of setting it then.
 */
static int reuse_fd_json(struct json *j, const struct ma_env *env) {
	LIBBPF_OPTS(bpf_map_create_opts, create, .map_extra = MA_REUSED_EXTRA);
	struct bpf_object *obj;
	struct bpf_map *bloom;
	int open_errno, fd;

	fd = bpf_map_create(BPF_MAP_TYPE_BLOOM_FILTER, "gobpfgo_bloom", 0, sizeof(__u32), 16, &create);
	if (fd < 0)
		return fd;

	obj = open_object(env, MA_ATTRS_OBJECT, false, &open_errno);
	if (!obj) {
		close(fd);
		return -open_errno;
	}

	bloom = bpf_object__find_map_by_name(obj, "bloom");
	json_obj_begin(j, "reuse_fd");
	json_s32(j, "reuse_errno", op_errno(bpf_map__reuse_fd(bloom, fd)));
	json_u64(j, "map_extra", bpf_map__map_extra(bloom));
	json_s32(j, "set_map_extra_errno", op_errno(bpf_map__set_map_extra(bloom, 1)));
	json_obj_end(j);
	bpf_object__close(obj);
	close(fd);
	return 0;
}

/*
 * numa_json opens map_attrs.bpf.o, leaves everything but numa out, puts
 * numa on MA_OFFLINE_NODE and prints the set's errno, the node read back
 * and the errno of the load, which the kernel refuses.
 */
static int numa_json(struct json *j, const struct ma_env *env) {
	struct bpf_object *obj;
	struct bpf_map *numa;
	int open_errno, err;

	obj = open_object(env, MA_ATTRS_OBJECT, false, &open_errno);
	if (!obj)
		return -open_errno;

	err  = keep_only(obj, "numa");
	numa = bpf_object__find_map_by_name(obj, "numa");
	json_obj_begin(j, "numa");
	json_s32(j, "set_numa_node_errno", op_errno(bpf_map__set_numa_node(numa, MA_OFFLINE_NODE)));
	json_u32(j, "numa_node", bpf_map__numa_node(numa));
	if (!err)
		json_s32(j, "load_errno", op_errno(bpf_object__load(obj)));
	json_obj_end(j);
	bpf_object__close(obj);
	return err;
}

/* pin_bloom pins at path a bloom filter of bloom's definition with map_extra extra. */
static int pin_bloom(const char *path, __u64 extra) {
	LIBBPF_OPTS(bpf_map_create_opts, create, .map_extra = extra);
	int fd, err;

	fd = bpf_map_create(BPF_MAP_TYPE_BLOOM_FILTER, "bloom", 0, sizeof(__u32), 16, &create);
	if (fd < 0)
		return fd;
	err = bpf_obj_pin(fd, path);
	close(fd);
	return err;
}

/*
 * pinned_bloom_json pins a bloom filter with map_extra extra at <root>/name,
 * loads map_attrs.bpf.o's bloom alone with that pin path, and prints under
 * key the load errno, libbpf's first warning and whether bloom reports
 * pinned.
 */
static int pinned_bloom_json(struct json *j, const struct ma_env *env, const char *key, const char *name, __u64 extra) {
	char path[PATH_MAX];
	struct bpf_object *obj;
	struct bpf_map *bloom;
	int open_errno, err;

	snprintf(path, sizeof(path), "%s/%s", env->root, name);
	err = pin_bloom(path, extra);
	if (err)
		return err;

	obj = open_object(env, MA_ATTRS_OBJECT, false, &open_errno);
	if (!obj)
		return -open_errno;

	bloom = bpf_object__find_map_by_name(obj, "bloom");
	err   = keep_only(obj, "bloom");
	err   = err ?: bpf_map__set_pin_path(bloom, path);
	if (!err) {
		json_obj_begin_compact(j, key);
		oracle_warning_reset();
		json_s32(j, "load_errno", op_errno(bpf_object__load(obj)));
		warning_json(j, env, "load_warning");
		json_bool(j, "is_pinned", bpf_map__is_pinned(bloom));
		json_obj_end(j);
	}
	bpf_object__close(obj);
	return err;
}

/*
 * extra_reuse_json loads bloom with a pin path where a bloom filter with
 * its own map_extra is pinned, which the load takes, and where one with
 * another map_extra is, which the load refuses.
 */
static int extra_reuse_json(struct json *j, const struct ma_env *env) {
	int err;

	json_obj_begin(j, "extra_reuse");
	err = pinned_bloom_json(j, env, "same", "bloom_same", MA_BLOOM_EXTRA);
	err = err ?: pinned_bloom_json(j, env, "other", "bloom_other", MA_OTHER_EXTRA);
	json_obj_end(j);
	return err;
}

/* error_json opens name and prints the open errno and libbpf's first warning. */
static void error_json(struct json *j, const struct ma_env *env, const char *name) {
	struct bpf_object *obj;
	int open_errno;

	obj = open_object(env, name, false, &open_errno);
	json_obj_begin_compact(j, NULL);
	json_str(j, "object", name);
	json_s32(j, "open_errno", open_errno);
	json_str(j, "open_warning", obj ? "" : oracle_first_warning());
	json_obj_end(j);
	bpf_object__close(obj);
}

static int remove_entry(const char *path, const struct stat *st, int flag, struct FTW *ftw) {
	(void)st;
	(void)flag;
	(void)ftw;
	return remove(path);
}

/* pin_cases_json runs the cases that pin maps under the pin root. */
static int pin_cases_json(struct json *j, struct ma_env *env) {
	int err;

	err = first_json(j, env);
	err = err ?: reuse_json(j, env);
	err = err ?: mismatch_json(j, env);
	err = err ?: reused_mismatch_json(j, env);
	err = err ?: set_pin_path_json(j, env);
	return err ?: not_bpffs_json(j, env);
}

/*
 * oracle_map_attrs prints how libbpf handles the pinning, numa_node and
 * map_extra members of map definitions for the objects in the progs
 * directory dir. The pin cases run under a new directory on /sys/fs/bpf,
 * printed as <root> and removed at the end: a first load that pins a map,
 * a second that reuses it, an object whose definition does not match it,
 * with and without a map it reused before the mismatch, pin paths set
 * before the load and bpf_object__pin_maps; then a pin root under /tmp,
 * which is not on bpffs. The other cases load maps with a NUMA node and
 * map_extra, load a bloom filter over pinned ones with its own and another
 * map_extra, reuse a bloom filter and print the refused definitions. It needs root: it loads, creates maps, attaches
 * and pins.
 */
int oracle_map_attrs(const char *dir) {
	struct oracle_meta meta = {.case_name = "map-attrs", .commit = true, .version = true};
	struct ma_env env       = {.dir = dir};
	libbpf_print_fn_t old_print;
	struct json j;
	int err;
	size_t i;

	snprintf(env.root, sizeof(env.root), "%s", MA_ROOT_TEMPLATE);
	if (!mkdtemp(env.root)) {
		fprintf(stderr, "map-attrs: mkdtemp %s: %s\n", env.root, strerror(errno));
		return 1;
	}

	old_print = libbpf_set_print(oracle_capture_warning);
	json_init(&j, stdout);
	json_obj_begin(&j, NULL);
	oracle_meta(&j, &meta);
	err = pin_cases_json(&j, &env);
	err = err ?: attrs_json(&j, &env);
	err = err ?: extra_reuse_json(&j, &env);
	err = err ?: reuse_fd_json(&j, &env);
	err = err ?: numa_json(&j, &env);
	if (!err) {
		json_arr_begin(&j, "errors");
		for (i = 0; i < ORACLE_ARRAY_SIZE(ma_errors); i++)
			error_json(&j, &env, ma_errors[i]);
		json_arr_end(&j);
		json_obj_end(&j);
		fputc('\n', stdout);
	}
	libbpf_set_print(old_print);
	nftw(env.root, remove_entry, 8, FTW_DEPTH | FTW_PHYS);
	if (err)
		fprintf(stderr, "map-attrs: %s\n", strerror(err < 0 ? -err : EINVAL));
	return err != 0;
}
