// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include "oracle.h"

#include "bpf.h"
#include "libbpf.h"

#include <linux/bpf.h>

#include <dirent.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/*
 * A placeholder case opens map_autocreate.bpf.o, gives the map reuse an
 * existing array with bpf_map__reuse_fd, turns the map off's autocreate off
 * and loads the object when load is set.
 */
struct placeholder_case {
	const char *name;
	const char *reuse;
	const char *off;
	bool load;
};

static const struct placeholder_case placeholder_cases[] = {
	{.name = "skip-unused", .off = "unused", .load = true},
	{.name = "skip-used", .off = "used", .load = true},
	{.name = "reuse-used", .reuse = "used", .off = "unused"},
};

/*
 * oracle_fd_kind names what a map descriptor refers to: "none" for a negative
 * descriptor, "bpf-map" for a kernel map, "placeholder" for libbpf's
 * placeholder memfd, "closed" for a number that is not open and "other"
 * for anything else.
 */
const char *oracle_fd_kind(int fd) {
	char path[64], target[PATH_MAX];
	ssize_t len;

	if (fd < 0)
		return "none";

	snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
	len = readlink(path, target, sizeof(target) - 1);
	if (len < 0)
		return "closed";

	target[len] = '\0';
	if (strcmp(target, "anon_inode:bpf-map") == 0)
		return "bpf-map";
	if (strcmp(target, "/memfd:libbpf-placeholder-fd (deleted)") == 0)
		return "placeholder";
	return "other";
}

#define PLACEHOLDER_MAX 64

/* A placeholder set holds descriptor numbers that are placeholder memfds. */
struct placeholder_set {
	int fds[PLACEHOLDER_MAX];
	size_t cnt;
};

/* placeholder_has reports whether fd is in set. */
static bool placeholder_has(const struct placeholder_set *set, int fd) {
	size_t i;

	for (i = 0; i < set->cnt; i++) {
		if (set->fds[i] == fd)
			return true;
	}
	return false;
}

/*
 * placeholder_scan fills set with this process's descriptors that are
 * placeholder memfds and are not in skip, which may be NULL. libbpf keeps a
 * map's descriptor private until the load, so this is how the oracle sees
 * the placeholders the open made.
 */
static void placeholder_scan(struct placeholder_set *set, const struct placeholder_set *skip) {
	struct dirent *ent;
	DIR *dir;
	int fd;

	set->cnt = 0;
	dir      = opendir("/proc/self/fd");
	if (!dir)
		return;

	while ((ent = readdir(dir)) != NULL) {
		if (ent->d_name[0] == '.')
			continue;

		fd = atoi(ent->d_name);
		if (fd == dirfd(dir) || strcmp(oracle_fd_kind(fd), "placeholder") != 0)
			continue;
		if (skip && placeholder_has(skip, fd))
			continue;
		if (set->cnt < PLACEHOLDER_MAX)
			set->fds[set->cnt++] = fd;
	}
	closedir(dir);
}

/*
 * oracle_placeholder_count returns how many placeholder memfds this process
 * has open.
 */
size_t oracle_placeholder_count(void) {
	struct placeholder_set set;

	placeholder_scan(&set, NULL);
	return set.cnt;
}

/* op_errno turns a libbpf return value into a positive errno, 0 for success. */
static int32_t op_errno(int ret) {
	return ret < 0 ? -ret : 0;
}

/*
 * map_state_json prints a map's autocreate flag and what bpf_map__fd
 * returns for it.
 */
static void map_state_json(struct json *j, const struct bpf_map *map) {
	json_obj_begin_compact(j, NULL);
	json_str(j, "name", bpf_map__name(map));
	json_bool(j, "autocreate", bpf_map__autocreate(map));
	json_str(j, "fd", oracle_fd_kind(bpf_map__fd(map)));
	json_obj_end(j);
}

/*
 * map_ops_json prints a map's state, whether its descriptor is one of the
 * placeholders the open made, then the errno of each element operation with
 * zeroed buffers of the map's sizes, in this order, and of
 * bpf_map__set_autocreate with the map's current flag.
 */
static void map_ops_json(struct json *j, struct bpf_map *map, const struct placeholder_set *opened) {
	size_t key_sz = bpf_map__key_size(map), value_sz = bpf_map__value_size(map);
	uint8_t key[8] = {0}, next_key[8] = {0}, value[8] = {0};

	json_obj_begin_compact(j, NULL);
	json_str(j, "name", bpf_map__name(map));
	json_bool(j, "autocreate", bpf_map__autocreate(map));
	json_str(j, "fd", oracle_fd_kind(bpf_map__fd(map)));
	json_bool(j, "fd_from_open", placeholder_has(opened, bpf_map__fd(map)));
	json_s32(j, "lookup_errno", op_errno(bpf_map__lookup_elem(map, key, key_sz, value, value_sz, 0)));
	json_s32(j, "update_errno", op_errno(bpf_map__update_elem(map, key, key_sz, value, value_sz, 0)));
	json_s32(j, "lookup_and_delete_errno", op_errno(bpf_map__lookup_and_delete_elem(map, key, key_sz, value, value_sz, 0)));
	json_s32(j, "delete_errno", op_errno(bpf_map__delete_elem(map, key, key_sz, 0)));
	json_s32(j, "next_key_errno", op_errno(bpf_map__get_next_key(map, NULL, next_key, key_sz)));
	json_s32(j, "set_autocreate_errno", op_errno(bpf_map__set_autocreate(map, bpf_map__autocreate(map))));
	json_obj_end(j);
}

/*
 * reuse_array gives map a new single-entry array with a 4-byte key and an
 * 8-byte value, the geometry of map_autocreate.bpf.o's maps, and returns
 * the errno of bpf_map__reuse_fd. The array's own descriptor is closed;
 * the map keeps its duplicate.
 */
static int32_t reuse_array(struct bpf_map *map) {
	int fd, err;

	fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, "gobpfgo_reuse", 4, 8, 1, NULL);
	if (fd < 0)
		return op_errno(fd);

	err = bpf_map__reuse_fd(map, fd);
	close(fd);
	return op_errno(err);
}

/*
 * placeholder_case_json runs one case and prints the maps after the open
 * and how many placeholder memfds the open made, the errnos of the reuse,
 * the autocreate change and the load, and each map's state and element
 * operations at the end.
 */
static int placeholder_case_json(struct json *j, const char *path, const struct placeholder_case *c) {
	struct placeholder_set before, opened;
	struct bpf_object *obj;
	struct bpf_map *map;
	long err;

	placeholder_scan(&before, NULL);
	obj = bpf_object__open_file(path, NULL);
	err = libbpf_get_error(obj);
	if (err) {
		fprintf(stderr, "open %s: %s\n", path, strerror((int)-err));
		return 1;
	}

	placeholder_scan(&opened, &before);
	json_obj_begin(j, NULL);
	json_str(j, "name", c->name);
	json_u32(j, "open_placeholders", (uint32_t)opened.cnt);
	json_arr_begin(j, "open");
	bpf_object__for_each_map(map, obj) map_state_json(j, map);
	json_arr_end(j);

	if (c->reuse)
		json_s32(j, "reuse_errno", reuse_array(bpf_object__find_map_by_name(obj, c->reuse)));
	if (c->off)
		json_s32(j, "off_errno", op_errno(bpf_map__set_autocreate(bpf_object__find_map_by_name(obj, c->off), false)));
	if (c->load)
		json_s32(j, "load_errno", op_errno(bpf_object__load(obj)));

	json_arr_begin(j, "maps");
	bpf_object__for_each_map(map, obj) map_ops_json(j, map, &opened);
	json_arr_end(j);
	json_obj_end(j);

	bpf_object__close(obj);
	return 0;
}

/*
 * oracle_placeholder runs every placeholder case on the object at path. It
 * needs root: the load and the reused array create kernel maps.
 */
int oracle_placeholder(const char *path) {
	struct oracle_meta meta = {.case_name = "placeholder", .commit = true, .version = true};
	struct json j;
	size_t i;

	json_init(&j, stdout);
	json_obj_begin(&j, NULL);
	oracle_meta(&j, &meta);
	json_str(&j, "object", oracle_basename(path));
	json_arr_begin(&j, "cases");
	for (i = 0; i < ORACLE_ARRAY_SIZE(placeholder_cases); i++) {
		if (placeholder_case_json(&j, path, &placeholder_cases[i]))
			return 1;
	}
	json_arr_end(&j);
	json_obj_end(&j);
	fputc('\n', stdout);
	return 0;
}
