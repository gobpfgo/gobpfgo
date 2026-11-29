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
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define LIVE_OBJECT "live_data.bpf.o"
#define LIVE_KCONFIG "CONFIG_GOBPFGO_LIVE=42\n"

/* What the scenario writes through the .data and .bss mappings. */
#define LIVE_DATA_VALUE 0x4444444444444444ULL
#define LIVE_BSS_VALUE 0x5555555555555555ULL

/* The u64 slots of struct live_bss in live_data.bpf.c. */
#define LIVE_BSS_TGID 0
#define LIVE_BSS_VALUE_SLOT 1
#define LIVE_BSS_RUNS 2

/* The number of values read_globals records in seen. */
#define LIVE_SEEN_SLOTS 5

/* The largest map value the scenario copies, and the most mappings of BPF
 * maps it tracks.
 */
#define LIVE_MAX_VALUE 64
#define LIVE_MAX_MAPPINGS 64

/* A mapping of a BPF map in this process, from /proc/self/maps. */
struct live_mapping {
	char range[64];
	char perms[8];
};

struct live_mappings {
	size_t cnt;
	struct live_mapping items[LIVE_MAX_MAPPINGS];
};

/* op_errno turns a libbpf return value into a positive errno, 0 for success. */
static int32_t op_errno(int ret) {
	return ret < 0 ? -ret : 0;
}

static struct bpf_object *open_live(const char *dir) {
	LIBBPF_OPTS(bpf_object_open_opts, opts, .kconfig = LIVE_KCONFIG);
	char path[PATH_MAX];
	struct bpf_object *obj;

	snprintf(path, sizeof(path), "%s/%s", dir, LIVE_OBJECT);
	obj = bpf_object__open_file(path, &opts);
	if (libbpf_get_error(obj)) {
		fprintf(stderr, "open %s: %s\n", path, strerror(-(int)libbpf_get_error(obj)));
		return NULL;
	}
	return obj;
}

/* read_mappings records every mapping of a BPF map in this process. */
static int read_mappings(struct live_mappings *out) {
	char line[512], range[64], perms[8], file[256];
	FILE *f;

	f = fopen("/proc/self/maps", "r");
	if (!f)
		return -errno;

	out->cnt = 0;
	while (fgets(line, sizeof(line), f)) {
		if (sscanf(line, "%63s %7s %*s %*s %*s %255s", range, perms, file) != 3)
			continue;
		if (strcmp(file, "anon_inode:bpf-map") != 0 || out->cnt == LIVE_MAX_MAPPINGS)
			continue;

		strcpy(out->items[out->cnt].range, range);
		strcpy(out->items[out->cnt].perms, perms);
		out->cnt++;
	}
	fclose(f);
	return 0;
}

static bool has_range(const struct live_mappings *set, const char *range) {
	size_t i;

	for (i = 0; i < set->cnt; i++) {
		if (strcmp(set->items[i].range, range) == 0)
			return true;
	}
	return false;
}

static int compare_perms(const void *a, const void *b) {
	return strcmp(*(const char *const *)a, *(const char *const *)b);
}

/*
 * mappings_json prints the sorted permissions of every mapping of a BPF map
 * that this process has now and did not have in baseline.
 */
static int mappings_json(struct json *j, const char *key, const struct live_mappings *baseline) {
	const char *perms[LIVE_MAX_MAPPINGS];
	struct live_mappings now;
	size_t i, cnt = 0;
	int err;

	err = read_mappings(&now);
	if (err)
		return err;

	for (i = 0; i < now.cnt; i++) {
		if (!has_range(baseline, now.items[i].range))
			perms[cnt++] = now.items[i].perms;
	}
	qsort(perms, cnt, sizeof(perms[0]), compare_perms);

	json_arr_begin_compact(j, key);
	for (i = 0; i < cnt; i++)
		json_str(j, NULL, perms[i]);
	json_arr_end(j);
	return 0;
}

/*
 * initial_value_json prints what bpf_map__initial_value returns for map:
 * its bytes, or nothing when it returns NULL.
 */
static void initial_value_json(struct json *j, const struct bpf_map *map) {
	const void *data;
	size_t size = 0;

	data = bpf_map__initial_value(map, &size);
	if (data)
		json_hex(j, "initial_value", data, size);
}

/*
 * write_errno copies the size bytes at data into a pipe and reads them back
 * into data, which leaves them unchanged, and returns the errno of the read:
 * 0 when the memory is writable and EFAULT when it is read-only.
 */
static int32_t write_errno(void *data, size_t size) {
	uint8_t copy[LIVE_MAX_VALUE];
	int fds[2], err = 0;

	if (size > sizeof(copy))
		return EOVERFLOW;
	if (pipe(fds))
		return errno;

	memcpy(copy, data, size);
	if (write(fds[1], copy, size) != (ssize_t)size)
		err = EIO;
	else if (read(fds[0], data, size) < 0)
		err = errno;

	close(fds[0]);
	close(fds[1]);
	return err;
}

/* open_maps_json prints each map's metadata and initial value after the open. */
static void open_maps_json(struct json *j, struct bpf_object *obj) {
	struct bpf_map *map;

	json_arr_begin(j, "maps");
	bpf_object__for_each_map(map, obj) {
		json_obj_begin_compact(j, NULL);
		json_str(j, "name", bpf_map__name(map));
		json_u32(j, "type", bpf_map__type(map));
		json_u32(j, "map_flags", bpf_map__map_flags(map));
		json_u32(j, "value_size", bpf_map__value_size(map));
		json_bool(j, "internal", bpf_map__is_internal(map));
		initial_value_json(j, map);
		json_obj_end(j);
	}
	json_arr_end(j);
}

/*
 * loaded_maps_json prints each map's initial value after the load and, for
 * a map that has one, whether its memory can be written.
 */
static void loaded_maps_json(struct json *j, struct bpf_object *obj) {
	struct bpf_map *map;
	size_t size = 0;
	void *data;

	json_arr_begin(j, "maps");
	bpf_object__for_each_map(map, obj) {
		json_obj_begin_compact(j, NULL);
		json_str(j, "name", bpf_map__name(map));
		initial_value_json(j, map);
		data = bpf_map__initial_value(map, &size);
		if (data)
			json_s32(j, "write_errno", write_errno(data, size));
		json_obj_end(j);
	}
	json_arr_end(j);
}

/*
 * set_errno returns the errno of setting map's initial value to a copy of
 * the bytes it has, or to zeroes when it has none, so a set that succeeds
 * changes nothing.
 */
static int32_t set_errno(struct bpf_map *map) {
	uint8_t value[LIVE_MAX_VALUE] = {0};
	size_t size                   = bpf_map__value_size(map);
	const void *data;

	data = bpf_map__initial_value(map, &size);
	if (size > sizeof(value))
		return EOVERFLOW;
	if (data)
		memcpy(value, data, size);
	return op_errno(bpf_map__set_initial_value(map, value, size));
}

/* set_errnos_json prints set_errno for each map of obj. */
static void set_errnos_json(struct json *j, const char *key, struct bpf_object *obj) {
	struct bpf_map *map;

	json_arr_begin_compact(j, key);
	bpf_object__for_each_map(map, obj) {
		json_s32(j, NULL, set_errno(map));
	}
	json_arr_end(j);
}

/* bad_size_errno returns the errno of setting map's initial value to one byte more than its value. */
static int32_t bad_size_errno(struct bpf_map *map) {
	uint8_t value[LIVE_MAX_VALUE + 1] = {0};
	size_t size                       = bpf_map__value_size(map) + 1;

	if (size > sizeof(value))
		return EOVERFLOW;
	return op_errno(bpf_map__set_initial_value(map, value, size));
}

/*
 * open_json prints the maps after the open, the errno of setting each one's
 * initial value to the bytes it has, and of a .data value one byte too
 * long.
 */
static void open_json(struct json *j, struct bpf_object *obj) {
	json_obj_begin(j, "open");
	open_maps_json(j, obj);
	set_errnos_json(j, "set_errnos", obj);
	json_s32(j, "bad_size_errno", bad_size_errno(bpf_object__find_map_by_name(obj, ".data")));
	json_obj_end(j);
}

static uint64_t *live_value(struct bpf_object *obj, const char *name) {
	size_t size = 0;

	return bpf_map__initial_value(bpf_object__find_map_by_name(obj, name), &size);
}

/*
 * seen_json prints the values read_globals recorded and the .data element
 * as a lookup returns it.
 */
static int seen_json(struct json *j, struct bpf_object *obj) {
	struct bpf_map *seen = bpf_object__find_map_by_name(obj, "seen");
	uint64_t value, data;
	__u32 key, zero = 0;

	json_arr_begin_compact(j, "seen");
	for (key = 0; key < LIVE_SEEN_SLOTS; key++) {
		if (bpf_map__lookup_elem(seen, &key, sizeof(key), &value, sizeof(value), 0))
			return -errno;
		json_u64(j, NULL, value);
	}
	json_arr_end(j);

	if (bpf_map__lookup_elem(bpf_object__find_map_by_name(obj, ".data"), &zero, sizeof(zero), &data, sizeof(data), 0))
		return -errno;
	json_u64(j, "data_lookup", data);
	return 0;
}

/*
 * run_json writes new .data and .bss values and this process's tgid through
 * the mappings bpf_map__initial_value returns, attaches read_globals, calls
 * getppid once and prints what the program read and the run count it wrote
 * into the mapped .bss.
 */
static int run_json(struct json *j, struct bpf_object *obj) {
	uint64_t *data = live_value(obj, ".data"), *bss = live_value(obj, ".bss");
	struct bpf_link *link;
	int err;

	if (!data || !bss)
		return -ENOENT;

	data[0]                  = LIVE_DATA_VALUE;
	bss[LIVE_BSS_VALUE_SLOT] = LIVE_BSS_VALUE;
	bss[LIVE_BSS_TGID]       = (uint64_t)getpid();
	link                     = bpf_program__attach(bpf_object__find_program_by_name(obj, "read_globals"));
	if (!link)
		return -errno;

	getppid();
	bpf_link__destroy(link);
	err = seen_json(j, obj);
	json_u64(j, "runs", bss[LIVE_BSS_RUNS]);
	return err;
}

/*
 * load_json loads obj and prints each map's initial value and whether it can
 * be written, the new mappings of BPF maps, the errno of setting each map's
 * initial value, and what read_globals read after the scenario wrote
 * through the mappings.
 */
static int load_json(struct json *j, struct bpf_object *obj, const struct live_mappings *baseline) {
	int err;

	json_obj_begin(j, "load");
	err = bpf_object__load(obj);
	json_s32(j, "load_errno", op_errno(err));
	if (err)
		return err;

	loaded_maps_json(j, obj);
	err = mappings_json(j, "mappings", baseline);
	set_errnos_json(j, "set_errnos", obj);
	err = err ?: run_json(j, obj);
	json_obj_end(j);
	return err;
}

/*
 * failed_json opens the object again with read_globals untyped, which fails
 * the load after the maps are created and mapped, and prints the load
 * errno, each map's initial value and the mappings after the failed load,
 * and the mappings after the close.
 */
static int failed_json(struct json *j, const char *dir, const struct live_mappings *baseline) {
	struct bpf_object *obj;
	struct bpf_map *map;
	int err;

	obj = open_live(dir);
	if (!obj)
		return -ENOENT;

	json_obj_begin(j, "failed");
	err = bpf_program__set_type(bpf_object__find_program_by_name(obj, "read_globals"), BPF_PROG_TYPE_UNSPEC);
	if (err) {
		bpf_object__close(obj);
		return err;
	}

	json_s32(j, "load_errno", op_errno(bpf_object__load(obj)));
	json_arr_begin(j, "maps");
	bpf_object__for_each_map(map, obj) {
		json_obj_begin_compact(j, NULL);
		json_str(j, "name", bpf_map__name(map));
		initial_value_json(j, map);
		json_obj_end(j);
	}
	json_arr_end(j);
	err = mappings_json(j, "mappings", baseline);
	bpf_object__close(obj);
	err = err ?: mappings_json(j, "closed_mappings", baseline);
	json_obj_end(j);
	return err;
}

/*
 * live_json opens live_data.bpf.o, prints the open, loads and runs it as
 * load_json describes, and prints the mappings left after the close.
 */
static int live_json(struct json *j, const char *dir, const struct live_mappings *baseline) {
	struct bpf_object *obj;
	int err;

	obj = open_live(dir);
	if (!obj)
		return -ENOENT;

	json_str(j, "object", LIVE_OBJECT);
	json_str(j, "kconfig", LIVE_KCONFIG);
	open_json(j, obj);
	err = load_json(j, obj, baseline);
	bpf_object__close(obj);
	return err ?: mappings_json(j, "closed_mappings", baseline);
}

/*
 * oracle_live_data prints how libbpf exposes the internal maps of
 * live_data.bpf.o, in the progs directory dir, before and after the load:
 * the initial values, the mappings of the kernel maps and their protection,
 * the set refusals, a write through the mappings that the program reads,
 * and a load that fails after the maps were mapped. It needs root: it
 * loads and attaches.
 */
int oracle_live_data(const char *dir) {
	struct oracle_meta meta = {.case_name = "live-data", .commit = true, .version = true};
	struct live_mappings baseline;
	struct json j;
	int err;

	err = read_mappings(&baseline);
	if (err) {
		fprintf(stderr, "live-data: read /proc/self/maps: %s\n", strerror(-err));
		return 1;
	}

	json_init(&j, stdout);
	json_obj_begin(&j, NULL);
	oracle_meta(&j, &meta);
	err = live_json(&j, dir, &baseline);
	err = err ?: failed_json(&j, dir, &baseline);
	if (err) {
		fprintf(stderr, "live-data: %s\n", strerror(err < 0 ? -err : EINVAL));
		return 1;
	}

	json_obj_end(&j);
	fputc('\n', stdout);
	return 0;
}
