// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include "oracle.h"

#include "bpf.h"
#include "libbpf.h"

#include <linux/bpf.h>

#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* arena_counter's value in the image the scenario sets before the load. */
#define ARENA_SET_COUNTER 100

/* The first warning libbpf printed since warning_reset, without its prefix. */
static char first_warning[512];

/*
 * capture_warning keeps the first LIBBPF_WARN message, so a case can print
 * the reason libbpf gave for a refusal.
 */
static int capture_warning(enum libbpf_print_level level, const char *format, va_list args) {
	static const char prefix[] = "libbpf: ";
	size_t len, skip = 0;

	if (level != LIBBPF_WARN || first_warning[0])
		return 0;

	vsnprintf(first_warning, sizeof(first_warning), format, args);
	if (strncmp(first_warning, prefix, strlen(prefix)) == 0)
		skip = strlen(prefix);
	len = strlen(first_warning + skip);
	memmove(first_warning, first_warning + skip, len + 1);
	if (len && first_warning[len - 1] == '\n')
		first_warning[len - 1] = '\0';
	return 0;
}

static void warning_reset(void) {
	first_warning[0] = '\0';
}

static struct bpf_object *open_object(const char *dir, const char *name, int *open_errno) {
	char path[PATH_MAX];
	struct bpf_object *obj;
	long err;

	snprintf(path, sizeof(path), "%s/%s", dir, name);
	warning_reset();
	obj         = bpf_object__open_file(path, NULL);
	err         = libbpf_get_error(obj);
	*open_errno = (int)-err;
	return err ? NULL : obj;
}

static struct bpf_map *arena_map(struct bpf_object *obj) {
	struct bpf_map *map;

	bpf_object__for_each_map(map, obj) {
		if (bpf_map__type(map) == BPF_MAP_TYPE_ARENA)
			return map;
	}
	return NULL;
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
 * open_maps_json prints each map's metadata after the open, and the initial
 * value of the ARENA map.
 */
static void open_maps_json(struct json *j, struct bpf_object *obj) {
	struct bpf_map *map;

	json_arr_begin(j, "maps");
	bpf_object__for_each_map(map, obj) {
		json_obj_begin_compact(j, NULL);
		json_str(j, "name", bpf_map__name(map));
		json_u32(j, "type", bpf_map__type(map));
		json_u32(j, "map_flags", bpf_map__map_flags(map));
		json_u32(j, "max_entries", bpf_map__max_entries(map));
		json_u32(j, "key_size", bpf_map__key_size(map));
		json_u32(j, "value_size", bpf_map__value_size(map));
		json_bool(j, "internal", bpf_map__is_internal(map));
		if (bpf_map__type(map) == BPF_MAP_TYPE_ARENA)
			initial_value_json(j, map);
		json_obj_end(j);
	}
	json_arr_end(j);
}

/*
 * map_index returns the index in obj's map order of the map whose
 * descriptor is fd, or -1.
 */
static int map_index(struct bpf_object *obj, int fd) {
	struct bpf_map *map;
	int i = 0;

	bpf_object__for_each_map(map, obj) {
		if (bpf_map__fd(map) == fd)
			return i;
		i++;
	}
	return -1;
}

/*
 * insns_json prints prog's final instructions with the map descriptor of
 * each map ld_imm64 replaced by the map's index, so the bytes do not depend
 * on descriptor numbers.
 */
static int insns_json(struct json *j, struct bpf_object *obj, const struct bpf_program *prog) {
	size_t cnt = bpf_program__insn_cnt(prog);
	struct bpf_insn *insns;
	size_t i;

	insns = malloc(cnt * sizeof(*insns));
	if (!insns)
		return 1;
	memcpy(insns, bpf_program__insns(prog), cnt * sizeof(*insns));
	for (i = 0; i < cnt; i++) {
		if (insns[i].code != (BPF_LD | BPF_IMM | BPF_DW))
			continue;

		if (insns[i].src_reg == BPF_PSEUDO_MAP_FD || insns[i].src_reg == BPF_PSEUDO_MAP_VALUE)
			insns[i].imm = map_index(obj, insns[i].imm);
		i++;
	}
	json_hex(j, "insns", (const uint8_t *)insns, cnt * sizeof(*insns));
	free(insns);
	return 0;
}

/*
 * programs_json prints, for each program after the load, whether it loaded,
 * how many maps the kernel bound to it and its final instructions.
 */
static int programs_json(struct json *j, struct bpf_object *obj) {
	struct bpf_program *prog;

	json_arr_begin(j, "programs");
	bpf_object__for_each_program(prog, obj) {
		struct bpf_prog_info info;
		__u32 len = sizeof(info);

		memset(&info, 0, sizeof(info));
		if (bpf_prog_get_info_by_fd(bpf_program__fd(prog), &info, &len))
			return 1;

		json_obj_begin_compact(j, NULL);
		json_str(j, "name", bpf_program__name(prog));
		json_u32(j, "nr_map_ids", info.nr_map_ids);
		if (insns_json(j, obj, prog))
			return 1;
		json_obj_end(j);
	}
	json_arr_end(j);
	return 0;
}

/*
 * arena_tail returns where the load puts the globals when it places them at
 * the end of the arena: the last pages of map that hold size bytes.
 */
static const uint8_t *arena_tail(const struct bpf_map *map, size_t size) {
	long page = sysconf(_SC_PAGE_SIZE);
	size_t data_sz, mmap_sz;
	const uint8_t *base;
	size_t ignored;

	base    = bpf_map__initial_value(map, &ignored);
	mmap_sz = (size_t)page * bpf_map__max_entries(map);
	data_sz = (size + page - 1) / page * page;
	return base + mmap_sz - data_sz;
}

/*
 * loaded_arena_json prints the kernel's view of the loaded ARENA map, what
 * bpf_map__initial_value and bpf_map__set_initial_value do after the load,
 * and the bytes at the end of the arena.
 */
static int loaded_arena_json(struct json *j, struct bpf_map *map, size_t image_size) {
	struct bpf_map_info info;
	__u32 len    = sizeof(info);
	uint8_t byte = 0;

	memset(&info, 0, sizeof(info));
	if (bpf_map_get_info_by_fd(bpf_map__fd(map), &info, &len))
		return 1;

	json_obj_begin(j, "arena");
	json_u32(j, "type", info.type);
	json_u32(j, "key_size", info.key_size);
	json_u32(j, "value_size", info.value_size);
	json_u32(j, "max_entries", info.max_entries);
	json_u32(j, "map_flags", info.map_flags);
	initial_value_json(j, map);
	json_s32(j, "set_errno", -bpf_map__set_initial_value(map, &byte, sizeof(byte)));
	json_hex(j, "tail", arena_tail(map, image_size), image_size);
	json_obj_end(j);
	return 0;
}

/*
 * set_arena_image gives map a copy of its initial value with arena_counter,
 * the first 8 bytes, set to ARENA_SET_COUNTER, and prints the errnos of a
 * set one byte short and of the full set. It returns the image size.
 */
static size_t set_arena_image(struct json *j, struct bpf_map *map) {
	uint64_t counter = ARENA_SET_COUNTER;
	uint8_t image[4096];
	const void *data;
	size_t size = 0;

	data = bpf_map__initial_value(map, &size);
	if (!data || size > sizeof(image) || size < sizeof(counter))
		return 0;

	memcpy(image, data, size);
	memcpy(image, &counter, sizeof(counter));
	json_s32(j, "set_short_errno", -bpf_map__set_initial_value(map, image, size - 1));
	json_s32(j, "set_errno", -bpf_map__set_initial_value(map, image, size));
	return size;
}

static int set_target_tgid(struct bpf_object *obj) {
	__u32 tgid = getpid();
	struct bpf_map *rodata;

	rodata = bpf_object__find_map_by_name(obj, ".rodata");
	if (!rodata)
		return 1;
	return bpf_map__set_initial_value(rodata, &tgid, sizeof(tgid));
}

/*
 * run_json attaches every program, calls getppid once, which runs both for
 * this process, and prints the .bss value the programs wrote, the initial
 * value, which is the start of the arena, and the end of the arena.
 */
static int run_json(struct json *j, struct bpf_object *obj, struct bpf_map *map, size_t image_size) {
	struct bpf_link *links[2] = {NULL, NULL};
	struct bpf_program *prog;
	struct bpf_map *bss;
	uint8_t value[64];
	int n = 0, i, zero = 0;

	bpf_object__for_each_program(prog, obj) {
		if (n == 2)
			return 1;

		links[n] = bpf_program__attach(prog);
		if (!links[n++])
			return 1;
	}
	getppid();
	for (i = 0; i < n; i++)
		bpf_link__destroy(links[i]);

	bss = bpf_object__find_map_by_name(obj, ".bss");
	if (!bss || bpf_map__value_size(bss) > sizeof(value) || bpf_map_lookup_elem(bpf_map__fd(bss), &zero, value))
		return 1;

	json_obj_begin(j, "run");
	json_hex(j, "bss", value, bpf_map__value_size(bss));
	initial_value_json(j, map);
	json_hex(j, "tail", arena_tail(map, image_size), image_size);
	json_obj_end(j);
	return 0;
}

/*
 * arena_object_json opens arena.bpf.o, prints its maps, sets the ARENA
 * map's image, loads it, prints the loaded ARENA map and programs, then
 * runs the programs once.
 */
static int arena_object_json(struct json *j, const char *dir) {
	struct bpf_object *obj;
	struct bpf_map *map;
	size_t image_size;
	int open_errno;

	obj = open_object(dir, "arena.bpf.o", &open_errno);
	map = obj ? arena_map(obj) : NULL;
	if (!map) {
		fprintf(stderr, "open arena.bpf.o: %s\n", strerror(open_errno));
		return 1;
	}

	json_str(j, "object", "arena.bpf.o");
	json_u32(j, "page_size", sysconf(_SC_PAGE_SIZE));
	json_obj_begin(j, "open");
	open_maps_json(j, obj);
	image_size = set_arena_image(j, map);
	json_obj_end(j);
	if (!image_size || set_target_tgid(obj)) {
		bpf_object__close(obj);
		return 1;
	}

	json_s32(j, "load_errno", -bpf_object__load(obj));
	if (loaded_arena_json(j, map, image_size) || programs_json(j, obj) || run_json(j, obj, map, image_size)) {
		bpf_object__close(obj);
		return 1;
	}
	bpf_object__close(obj);
	return 0;
}

/*
 * failed_load_json opens arena.bpf.o, sets the ARENA map's image, gives
 * count_runs no program type, which fails the load once the maps exist,
 * and prints the load errno and the initial value after the failed load.
 */
static int failed_load_json(struct json *j, const char *dir) {
	struct bpf_program *prog;
	struct bpf_object *obj;
	struct bpf_map *map;
	int open_errno;

	obj  = open_object(dir, "arena.bpf.o", &open_errno);
	map  = obj ? arena_map(obj) : NULL;
	prog = obj ? bpf_object__find_program_by_name(obj, "count_runs") : NULL;
	if (!map || !prog) {
		fprintf(stderr, "open arena.bpf.o: %s\n", strerror(open_errno));
		return 1;
	}

	json_obj_begin(j, "failed_load");
	if (!set_arena_image(j, map) || set_target_tgid(obj) || bpf_program__set_type(prog, BPF_PROG_TYPE_UNSPEC)) {
		bpf_object__close(obj);
		return 1;
	}
	json_s32(j, "load_errno", -bpf_object__load(obj));
	initial_value_json(j, map);
	json_obj_end(j);
	bpf_object__close(obj);
	return 0;
}

/*
 * named_object_json opens arena_named.bpf.o, whose ARENA map has no
 * globals, and prints its maps, the errno of a set initial value, the load
 * errno and the initial value after the load.
 */
static int named_object_json(struct json *j, const char *dir) {
	struct bpf_object *obj;
	struct bpf_map *map;
	uint8_t byte = 0;
	int open_errno;

	obj = open_object(dir, "arena_named.bpf.o", &open_errno);
	map = obj ? arena_map(obj) : NULL;
	if (!map) {
		fprintf(stderr, "open arena_named.bpf.o: %s\n", strerror(open_errno));
		return 1;
	}

	json_obj_begin(j, "named");
	json_str(j, "object", "arena_named.bpf.o");
	open_maps_json(j, obj);
	json_s32(j, "set_errno", -bpf_map__set_initial_value(map, &byte, sizeof(byte)));
	json_s32(j, "load_errno", -bpf_object__load(obj));
	initial_value_json(j, map);
	json_obj_end(j);
	bpf_object__close(obj);
	return 0;
}

/*
 * error_case_json opens name and prints the open errno and libbpf's first
 * warning; when the open succeeds, it loads and prints the load errno and
 * the first warning of the load.
 */
static void error_case_json(struct json *j, const char *dir, const char *name) {
	struct bpf_object *obj;
	int open_errno;

	obj = open_object(dir, name, &open_errno);
	json_obj_begin_compact(j, NULL);
	json_str(j, "object", name);
	json_s32(j, "open_errno", open_errno);
	if (!obj) {
		json_str(j, "open_warning", first_warning);
	} else {
		warning_reset();
		json_s32(j, "load_errno", -bpf_object__load(obj));
		json_str(j, "load_warning", first_warning);
		bpf_object__close(obj);
	}
	json_obj_end(j);
}

/*
 * oracle_arena prints how libbpf handles global __arena variables for the
 * objects in the progs directory dir: the open, initial value, load,
 * relocations and a run of arena.bpf.o, the initial value after a load of
 * it that fails once the arena is mapped, the ARENA map without globals of
 * arena_named.bpf.o, and the refusals of the objects without an ARENA map,
 * with two of them, with no .maps section and with too small an arena. It
 * needs root: it loads and attaches.
 */
int oracle_arena(const char *dir) {
	static const char *const errors[] = {"arena_no_map.bpf.o", "arena_two_maps.bpf.o", "arena_bad_reloc.bpf.o", "arena_small.bpf.o"};
	struct oracle_meta meta           = {.case_name = "arena", .commit = true, .version = true};
	libbpf_print_fn_t old_print;
	struct json j;
	int err = 0;
	size_t i;

	old_print = libbpf_set_print(capture_warning);
	json_init(&j, stdout);
	json_obj_begin(&j, NULL);
	oracle_meta(&j, &meta);
	err = arena_object_json(&j, dir) || failed_load_json(&j, dir) || named_object_json(&j, dir);
	if (!err) {
		json_arr_begin(&j, "errors");
		for (i = 0; i < ORACLE_ARRAY_SIZE(errors); i++)
			error_case_json(&j, dir, errors[i]);
		json_arr_end(&j);
		json_obj_end(&j);
		fputc('\n', stdout);
	}
	libbpf_set_print(old_print);
	return err;
}
