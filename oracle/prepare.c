// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#define _GNU_SOURCE

#include "oracle.h"

#include "bpf.h"
#include "libbpf.h"

#include <linux/bpf.h>

#include <dirent.h>
#include <errno.h>
#include <ftw.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define PR_STRATEGY_OBJECT "load_strategy.bpf.o"
#define PR_PIN_OBJECT "map_pin.bpf.o"
#define PR_MISMATCH_OBJECT "map_pin_mismatch.bpf.o"
#define PR_INSNS_OBJECT "set_insns.bpf.o"

/* The AUTO, MANUAL and verifier-refused programs of load_strategy.bpf.o. */
#define PR_AUTO_PROG "xdp_auto"
#define PR_MANUAL_PROG "tp_manual"
#define PR_REFUSED_PROG "xdp_rejected"

/* The pin root's template, which mkdtemp fills in, printed as PR_ROOT_TAG. */
#define PR_ROOT_TEMPLATE "/sys/fs/bpf/gobpfgo-prepare-XXXXXX"
#define PR_ROOT_TAG "<root>"

/*
 * How many bytes of a datagram sock_len keeps, how many it keeps once the
 * scenario rewrote its return value, and the size of the datagram sent.
 */
#define PR_SOCK_LEN 4
#define PR_SET_LEN 2
#define PR_DATAGRAM_LEN 8

/* The size of the kernel log buffers of the log cases. */
#define PR_LOG_SIZE 65536

/*
 * Text the kernel's BTF log and verifier log hold on every supported
 * kernel: the BTF header dump and the verifier's statistics line.
 */
#define PR_BTF_LOG_MARK "magic: 0xeb9f"
#define PR_PROG_LOG_MARK "processed "

/* The progs directory and the pin root of the scenario. */
struct pr_env {
	const char *dir;
	char root[sizeof(PR_ROOT_TEMPLATE)];
};

/* op_errno turns a libbpf return value into a positive errno, 0 for success. */
static int32_t op_errno(int ret) {
	return ret < 0 ? -ret : 0;
}

/* open_object opens name from the progs directory with opts, which may be NULL. */
static struct bpf_object *open_object(const struct pr_env *env, const char *name, const struct bpf_object_open_opts *opts) {
	char path[PATH_MAX];

	snprintf(path, sizeof(path), "%s/%s", env->dir, name);
	return bpf_object__open_file(path, opts);
}

/*
 * state_json prints, under key, what each map's descriptor refers to and,
 * for each program, whether it has a descriptor and how many instructions
 * bpf_program__insns gives.
 */
static void state_json(struct json *j, const char *key, struct bpf_object *obj) {
	struct bpf_program *prog;
	struct bpf_map *map;

	json_obj_begin(j, key);
	json_arr_begin(j, "maps");
	bpf_object__for_each_map(map, obj) {
		json_obj_begin_compact(j, NULL);
		json_str(j, "name", bpf_map__name(map));
		json_str(j, "fd", oracle_fd_kind(bpf_map__fd(map)));
		json_obj_end(j);
	}
	json_arr_end(j);
	json_arr_begin(j, "programs");
	bpf_object__for_each_program(prog, obj) {
		json_obj_begin_compact(j, NULL);
		json_str(j, "name", bpf_program__name(prog));
		json_bool(j, "loaded", bpf_program__fd(prog) >= 0);
		json_u64(j, "insn_cnt", bpf_program__insn_cnt(prog));
		json_obj_end(j);
	}
	json_arr_end(j);
	json_obj_end(j);
}

/*
 * The program setters of the setters table. Each sets the value the
 * program already has, so only its errno tells anything. The load strategy
 * stands for bpf_program__set_autoload too, which goes through the same
 * check but would turn a MANUAL program off.
 */
static int set_load_strategy(struct bpf_program *prog) {
	return bpf_program__set_load_strategy(prog, bpf_program__load_strategy(prog));
}

static int set_type(struct bpf_program *prog) {
	return bpf_program__set_type(prog, bpf_program__type(prog));
}

static int set_expected_attach_type(struct bpf_program *prog) {
	return bpf_program__set_expected_attach_type(prog, bpf_program__expected_attach_type(prog));
}

static int set_flags(struct bpf_program *prog) {
	return bpf_program__set_flags(prog, bpf_program__flags(prog));
}

static int set_log_level(struct bpf_program *prog) {
	return bpf_program__set_log_level(prog, bpf_program__log_level(prog));
}

static int set_log_buf(struct bpf_program *prog) {
	const char *buf;
	size_t size;

	buf = bpf_program__log_buf(prog, &size);
	return bpf_program__set_log_buf(prog, (char *)buf, size);
}

/*
 * set_insns passes a copy of the program's instructions, since libbpf may
 * move them before it copies the new ones in.
 */
static int set_insns(struct bpf_program *prog) {
	size_t cnt = bpf_program__insn_cnt(prog);
	struct bpf_insn *copy;
	int err;

	copy = calloc(cnt ? cnt : 1, sizeof(*copy));
	if (!copy)
		return -ENOMEM;

	memcpy(copy, bpf_program__insns(prog), cnt * sizeof(*copy));
	err = bpf_program__set_insns(prog, copy, cnt);
	free(copy);
	return err;
}

struct pr_setter {
	const char *name;
	int (*set)(struct bpf_program *prog);
};

static const struct pr_setter pr_setters[] = {
	{"set_load_strategy", set_load_strategy},
	{"set_type", set_type},
	{"set_expected_attach_type", set_expected_attach_type},
	{"set_flags", set_flags},
	{"set_log_level", set_log_level},
	{"set_log_buf", set_log_buf},
	{"set_insns", set_insns},
};

/* program_setters_json prints the errno of every setter on prog under its name. */
static void program_setters_json(struct json *j, struct bpf_program *prog) {
	size_t i;

	json_obj_begin_compact(j, bpf_program__name(prog));
	for (i = 0; i < ORACLE_ARRAY_SIZE(pr_setters); i++)
		json_s32(j, pr_setters[i].name, op_errno(pr_setters[i].set(prog)));
	json_obj_end(j);
}

/*
 * setters_json prints, under key, the setters' errnos on the AUTO and the
 * MANUAL program of load_strategy.bpf.o, the errno of setting the counts
 * map's autocreate flag to its own value and that of pinning the programs
 * under the pin root, which unpins what it pinned when a program has no
 * descriptor.
 */
static void setters_json(struct json *j, const char *key, const struct pr_env *env, struct bpf_object *obj) {
	struct bpf_map *counts = bpf_object__find_map_by_name(obj, "counts");

	json_obj_begin(j, key);
	program_setters_json(j, bpf_object__find_program_by_name(obj, PR_AUTO_PROG));
	program_setters_json(j, bpf_object__find_program_by_name(obj, PR_MANUAL_PROG));
	json_s32(j, "map_set_autocreate", op_errno(bpf_map__set_autocreate(counts, bpf_map__autocreate(counts))));
	json_s32(j, "pin_programs", op_errno(bpf_object__pin_programs(obj, env->root)));
	json_obj_end(j);
}

/*
 * root_text prints text into buf with the first occurrence of the pin root
 * replaced by PR_ROOT_TAG, and NULL as "".
 */
static const char *root_text(const struct pr_env *env, const char *text, char *buf, size_t size) {
	const char *found;

	if (!text)
		text = "";
	found = strstr(text, env->root);
	if (found)
		snprintf(buf, size, "%.*s%s%s", (int)(found - text), text, PR_ROOT_TAG, found + strlen(env->root));
	else
		snprintf(buf, size, "%s", text);
	return buf;
}

/*
 * refusal_json prints, under key, the errno of op on obj and libbpf's first
 * warning, with the pin root as PR_ROOT_TAG.
 */
static void refusal_json(struct json *j, const struct pr_env *env, const char *key, int (*op)(struct bpf_object *obj), struct bpf_object *obj) {
	char warning[PATH_MAX + 128];
	int err;

	oracle_warning_reset();
	err = op(obj);
	json_obj_begin_compact(j, key);
	json_s32(j, "errno", op_errno(err));
	json_str(j, "warning", root_text(env, oracle_first_warning(), warning, sizeof(warning)));
	json_obj_end(j);
}

/*
 * prepare_json prepares load_strategy.bpf.o, loads its MANUAL program, then
 * loads the object, and prints the state and the setters' errnos after the
 * open, the prepare and the load, and the refused calls: a second prepare,
 * a prepare after the load and a second load.
 */
static int prepare_json(struct json *j, const struct pr_env *env) {
	struct bpf_object *obj;

	obj = open_object(env, PR_STRATEGY_OBJECT, NULL);
	if (!obj)
		return -errno;

	json_obj_begin(j, "prepare");
	json_str(j, "object", PR_STRATEGY_OBJECT);
	setters_json(j, "open_setters", env, obj);
	json_s32(j, "prepare_errno", op_errno(bpf_object__prepare(obj)));
	state_json(j, "prepared", obj);
	setters_json(j, "prepared_setters", env, obj);
	refusal_json(j, env, "prepare_again", bpf_object__prepare, obj);
	json_s32(j, "manual_load_errno", op_errno(bpf_program__load(bpf_object__find_program_by_name(obj, PR_MANUAL_PROG))));
	json_s32(j, "load_errno", op_errno(bpf_object__load(obj)));
	state_json(j, "loaded", obj);
	setters_json(j, "loaded_setters", env, obj);
	refusal_json(j, env, "prepare_after_load", bpf_object__prepare, obj);
	refusal_json(j, env, "load_again", bpf_object__load, obj);
	json_obj_end(j);
	bpf_object__close(obj);
	return 0;
}

/*
 * map_pins_json prints, for each map of obj, its pin path, whether it
 * reports pinned and whether something is pinned at its path.
 */
static void map_pins_json(struct json *j, const struct pr_env *env, const char *key, struct bpf_object *obj) {
	char buf[PATH_MAX + sizeof(PR_ROOT_TAG)];
	const char *path;
	struct bpf_map *map;

	json_arr_begin(j, key);
	bpf_object__for_each_map(map, obj) {
		path = bpf_map__pin_path(map);
		json_obj_begin_compact(j, NULL);
		json_str(j, "name", bpf_map__name(map));
		json_str(j, "pin_path", root_text(env, path, buf, sizeof(buf)));
		json_bool(j, "is_pinned", bpf_map__is_pinned(map));
		json_bool(j, "pin_exists", path && access(path, F_OK) == 0);
		json_obj_end(j);
	}
	json_arr_end(j);
}

/* map_id returns the kernel id of map, or 0 when it has none. */
static __u32 map_id(const struct bpf_map *map) {
	struct bpf_map_info info = {};
	__u32 len                = sizeof(info);

	if (bpf_map_get_info_by_fd(bpf_map__fd(map), &info, &len))
		return 0;
	return info.id;
}

/* open_pinned opens name with the pin root as its pin_root_path. */
static struct bpf_object *open_pinned(const struct pr_env *env, const char *name) {
	LIBBPF_OPTS(bpf_object_open_opts, opts, .pin_root_path = env->root);

	return open_object(env, name, &opts);
}

/*
 * first_pin_json prepares map_pin.bpf.o under the empty pin root, which
 * creates and pins pinned, prints the pins and closes the object without
 * loading it; the pin stays. It returns pinned's kernel id in id.
 */
static int first_pin_json(struct json *j, const struct pr_env *env, __u32 *id) {
	char path[PATH_MAX];
	struct bpf_object *obj;

	obj = open_pinned(env, PR_PIN_OBJECT);
	if (!obj)
		return -errno;

	json_s32(j, "prepare_errno", op_errno(bpf_object__prepare(obj)));
	map_pins_json(j, env, "prepared_pins", obj);
	*id = map_id(bpf_object__find_map_by_name(obj, "pinned"));
	bpf_object__close(obj);
	snprintf(path, sizeof(path), "%s/pinned", env->root);
	json_bool(j, "pin_kept_after_close", access(path, F_OK) == 0);
	return 0;
}

/*
 * reuse_pin_json prepares map_pin.bpf.o again, which takes the map pinned
 * there, and loads it, printing whether pinned is the map of id.
 */
static int reuse_pin_json(struct json *j, const struct pr_env *env, __u32 id) {
	struct bpf_object *obj;

	obj = open_pinned(env, PR_PIN_OBJECT);
	if (!obj)
		return -errno;

	json_obj_begin(j, "reuse");
	json_s32(j, "prepare_errno", op_errno(bpf_object__prepare(obj)));
	json_bool(j, "same_map", map_id(bpf_object__find_map_by_name(obj, "pinned")) == id);
	json_s32(j, "load_errno", op_errno(bpf_object__load(obj)));
	json_obj_end(j);
	bpf_object__close(obj);
	return 0;
}

/*
 * mismatch_json prepares map_pin_mismatch.bpf.o under the pin root, whose
 * pinned has another definition than the map pinned there: the prepare
 * creates and pins fresh, unless an array is pinned as fresh already, then
 * refuses pinned. It prints the errno and first warning of the prepare,
 * the pins and descriptors after it and the errnos of the refused load and
 * prepare that follow, whose warnings the prepare case prints.
 */
static int mismatch_json(struct json *j, const struct pr_env *env, const char *key) {
	struct bpf_object *obj;

	obj = open_pinned(env, PR_MISMATCH_OBJECT);
	if (!obj)
		return -errno;

	json_obj_begin(j, key);
	refusal_json(j, env, "prepare", bpf_object__prepare, obj);
	map_pins_json(j, env, "pins", obj);
	state_json(j, "state", obj);
	json_s32(j, "load_after_errno", op_errno(bpf_object__load(obj)));
	json_s32(j, "prepare_after_errno", op_errno(bpf_object__prepare(obj)));
	json_obj_end(j);
	bpf_object__close(obj);
	return 0;
}

/* pin_fresh pins an array of fresh's definition at <root>/fresh. */
static int pin_fresh(const struct pr_env *env) {
	char path[PATH_MAX];
	int fd, err;

	snprintf(path, sizeof(path), "%s/fresh", env->root);
	fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, "fresh", sizeof(__u32), sizeof(__u64), 1, NULL);
	if (fd < 0)
		return fd;

	err = bpf_obj_pin(fd, path);
	close(fd);
	return err;
}

/*
 * pin_json runs the pin cases under the pin root: a prepare that pins and
 * a close without a load, a prepare and load that reuse the pinned map,
 * and a failed prepare, once with fresh created and once with fresh
 * reused.
 */
static int pin_json(struct json *j, const struct pr_env *env) {
	__u32 id = 0;
	int err;

	json_obj_begin(j, "pin");
	err = first_pin_json(j, env, &id);
	err = err ?: reuse_pin_json(j, env, id);
	err = err ?: mismatch_json(j, env, "mismatch");
	err = err ?: pin_fresh(env);
	err = err ?: mismatch_json(j, env, "reused_mismatch");
	json_obj_end(j);
	return err;
}

/*
 * received_len attaches prog to the receiving end of a new datagram socket
 * pair, sends PR_DATAGRAM_LEN bytes through it and returns how many
 * arrived, or a negative errno.
 */
static int received_len(struct bpf_program *prog) {
	char data[PR_DATAGRAM_LEN] = "gobpfgo", buf[64];
	int sv[2], fd = bpf_program__fd(prog), ret;

	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv))
		return -errno;

	ret = setsockopt(sv[1], SOL_SOCKET, SO_ATTACH_BPF, &fd, sizeof(fd));
	if (!ret && send(sv[0], data, sizeof(data), 0) != sizeof(data))
		ret = -1;
	if (!ret)
		ret = recv(sv[1], buf, sizeof(buf), MSG_DONTWAIT);
	if (ret < 0)
		ret = -errno;
	close(sv[0]);
	close(sv[1]);
	return ret;
}

/* rewrite_sock_len makes sock_len keep PR_SET_LEN bytes and returns the errno of bpf_program__set_insns. */
static int rewrite_sock_len(struct bpf_program *prog) {
	size_t cnt = bpf_program__insn_cnt(prog), i;
	struct bpf_insn *insns;
	int err = -ENOENT;

	insns = calloc(cnt ? cnt : 1, sizeof(*insns));
	if (!insns)
		return -ENOMEM;

	memcpy(insns, bpf_program__insns(prog), cnt * sizeof(*insns));
	for (i = 0; i < cnt; i++) {
		if (insns[i].code == (BPF_ALU64 | BPF_MOV | BPF_K) && insns[i].dst_reg == BPF_REG_0 && insns[i].imm == PR_SOCK_LEN) {
			insns[i].imm = PR_SET_LEN;
			err          = bpf_program__set_insns(prog, insns, cnt);
			break;
		}
	}
	free(insns);
	return err;
}

/*
 * insns_json loads set_insns.bpf.o as compiled and prints how much of a
 * datagram sock_len lets through, then prepares it again, rewrites the
 * immediate sock_len returns, loads it and prints the errnos, the final
 * instructions and how much gets through then, and the errno of setting
 * the instructions again after the load.
 */
static int insns_json(struct json *j, const struct pr_env *env) {
	struct bpf_program *prog;
	struct bpf_object *obj;

	obj = open_object(env, PR_INSNS_OBJECT, NULL);
	if (!obj)
		return -errno;

	json_obj_begin(j, "insns");
	json_s32(j, "compiled_load_errno", op_errno(bpf_object__load(obj)));
	json_s32(j, "compiled_received", received_len(bpf_object__find_program_by_name(obj, "sock_len")));
	bpf_object__close(obj);

	obj = open_object(env, PR_INSNS_OBJECT, NULL);
	if (!obj) {
		json_obj_end(j);
		return -errno;
	}

	prog = bpf_object__find_program_by_name(obj, "sock_len");
	json_s32(j, "prepare_errno", op_errno(bpf_object__prepare(obj)));
	json_s32(j, "set_insns_errno", op_errno(rewrite_sock_len(prog)));
	json_s32(j, "load_errno", op_errno(bpf_object__load(obj)));
	json_hex(j, "insns", (const uint8_t *)bpf_program__insns(prog), bpf_program__insn_cnt(prog) * sizeof(struct bpf_insn));
	json_s32(j, "received", received_len(prog));
	json_s32(j, "set_after_load_errno", op_errno(set_insns(prog)));
	json_obj_end(j);
	bpf_object__close(obj);
	return 0;
}

/* The two kernel log buffers of the log cases. */
static char pr_obj_log[PR_LOG_SIZE], pr_prog_log[PR_LOG_SIZE];

/*
 * open_logged opens load_strategy.bpf.o with pr_obj_log as its kernel log
 * buffer and level as its kernel log level, both buffers cleared.
 */
static struct bpf_object *open_logged(const struct pr_env *env, __u32 level) {
	LIBBPF_OPTS(bpf_object_open_opts, opts, .kernel_log_buf = pr_obj_log, .kernel_log_size = sizeof(pr_obj_log), .kernel_log_level = level);

	memset(pr_obj_log, 0, sizeof(pr_obj_log));
	memset(pr_prog_log, 0, sizeof(pr_prog_log));
	return open_object(env, PR_STRATEGY_OBJECT, &opts);
}

/*
 * refused_log_json turns on xdp_rejected, which the verifier refuses, with
 * pr_prog_log as its own log buffer, loads the object at log level 0 and
 * prints the errnos and which buffer the kernel wrote.
 */
static int refused_log_json(struct json *j, const struct pr_env *env) {
	struct bpf_program *prog;
	struct bpf_object *obj;

	obj = open_logged(env, 0);
	if (!obj)
		return -errno;

	prog = bpf_object__find_program_by_name(obj, PR_REFUSED_PROG);
	json_obj_begin(j, "refused");
	json_s32(j, "set_autoload_errno", op_errno(bpf_program__set_autoload(prog, true)));
	json_s32(j, "set_log_buf_errno", op_errno(bpf_program__set_log_buf(prog, pr_prog_log, sizeof(pr_prog_log))));
	json_u32(j, "log_level", bpf_program__log_level(prog));
	json_s32(j, "load_errno", op_errno(bpf_object__load(obj)));
	json_bool(j, "prog_log_written", pr_prog_log[0] != '\0');
	json_bool(j, "obj_log_written", pr_obj_log[0] != '\0');
	json_obj_end(j);
	bpf_object__close(obj);
	return 0;
}

/*
 * level_log_json opens the object at kernel log level 1, gives xdp_auto
 * pr_prog_log and tp_manual level 2, loads the object and then tp_manual,
 * and prints the levels, the errnos and what each buffer holds after each
 * load.
 */
static int level_log_json(struct json *j, const struct pr_env *env) {
	struct bpf_program *autop, *manual;
	struct bpf_object *obj;
	size_t size = 0;

	obj = open_logged(env, 1);
	if (!obj)
		return -errno;

	autop  = bpf_object__find_program_by_name(obj, PR_AUTO_PROG);
	manual = bpf_object__find_program_by_name(obj, PR_MANUAL_PROG);
	json_obj_begin(j, "level");
	json_u32(j, "auto_log_level", bpf_program__log_level(autop));
	json_s32(j, "set_log_buf_errno", op_errno(bpf_program__set_log_buf(autop, pr_prog_log, sizeof(pr_prog_log))));
	bpf_program__log_buf(autop, &size);
	json_u64(j, "auto_log_size", size);
	json_s32(j, "set_log_level_errno", op_errno(bpf_program__set_log_level(manual, 2)));
	json_u32(j, "manual_log_level", bpf_program__log_level(manual));
	json_s32(j, "load_errno", op_errno(bpf_object__load(obj)));
	json_bool(j, "obj_log_has_btf", strstr(pr_obj_log, PR_BTF_LOG_MARK) != NULL);
	json_bool(j, "obj_log_has_stats", strstr(pr_obj_log, PR_PROG_LOG_MARK) != NULL);
	json_bool(j, "prog_log_has_stats", strstr(pr_prog_log, PR_PROG_LOG_MARK) != NULL);
	json_s32(j, "manual_load_errno", op_errno(bpf_program__load(manual)));
	json_bool(j, "obj_log_has_stats_after_manual", strstr(pr_obj_log, PR_PROG_LOG_MARK) != NULL);
	json_obj_end(j);
	bpf_object__close(obj);
	return 0;
}

/* log_json runs the two log cases. */
static int log_json(struct json *j, const struct pr_env *env) {
	int err;

	json_obj_begin(j, "log");
	err = refused_log_json(j, env);
	err = err ?: level_log_json(j, env);
	json_obj_end(j);
	return err;
}

/*
 * is_bpf_fd reports whether target, what /proc/self/fd shows for a
 * descriptor, is a BPF object, such as a map, a program or a BTF, or
 * libbpf's placeholder memfd, and is_bpf_map whether it is a kernel map.
 */
static bool is_bpf_fd(const char *target) {
	return strncmp(target, "anon_inode:bpf", strlen("anon_inode:bpf")) == 0 || strcmp(target, "anon_inode:btf") == 0 || strcmp(target, "/memfd:libbpf-placeholder-fd (deleted)") == 0;
}

static bool is_bpf_map(const char *target) {
	return strcmp(target, "anon_inode:bpf-map") == 0;
}

/* fd_count returns how many of this process's descriptors match. */
static int fd_count(bool (*match)(const char *target)) {
	char target[PATH_MAX];
	struct dirent *ent;
	int cnt = 0;
	ssize_t len;
	DIR *dir;

	dir = opendir("/proc/self/fd");
	if (!dir)
		return -errno;

	while ((ent = readdir(dir)) != NULL) {
		if (ent->d_name[0] == '.' || atoi(ent->d_name) == dirfd(dir))
			continue;

		len = readlinkat(dirfd(dir), ent->d_name, target, sizeof(target) - 1);
		if (len < 0)
			continue;

		target[len] = '\0';
		if (match(target))
			cnt++;
	}
	closedir(dir);
	return cnt;
}

/*
 * close_json prepares load_strategy.bpf.o and closes it without a load,
 * and prints whether the prepare created kernel maps and whether the close
 * released every BPF descriptor the open and the prepare made.
 */
static int close_json(struct json *j, const struct pr_env *env) {
	int maps_before, fds_before;
	struct bpf_object *obj;

	maps_before = fd_count(is_bpf_map);
	fds_before  = fd_count(is_bpf_fd);
	obj         = open_object(env, PR_STRATEGY_OBJECT, NULL);
	if (!obj)
		return -errno;

	json_obj_begin(j, "close");
	json_s32(j, "prepare_errno", op_errno(bpf_object__prepare(obj)));
	json_bool(j, "maps_created", fd_count(is_bpf_map) > maps_before);
	bpf_object__close(obj);
	json_bool(j, "fds_released", fd_count(is_bpf_fd) == fds_before);
	json_obj_end(j);
	return 0;
}

static int remove_entry(const char *path, const struct stat *st, int flag, struct FTW *ftw) {
	(void)st;
	(void)flag;
	(void)ftw;
	return remove(path);
}

/*
 * oracle_prepare prints how libbpf splits the object load into
 * bpf_object__prepare and bpf_object__load for the objects in the progs
 * directory dir: the state and setter errnos after each step and the
 * refused calls, maps pinned by a prepare, a failed prepare,
 * bpf_program__set_insns after a prepare, the per-program log buffer and
 * level, and a close after a prepare. The pin cases run under a new
 * directory on /sys/fs/bpf, printed as <root> and removed at the end. It
 * needs root: it loads, creates maps and pins.
 */
int oracle_prepare(const char *dir) {
	struct oracle_meta meta = {.case_name = "prepare", .commit = true, .version = true};
	struct pr_env env       = {.dir = dir};
	libbpf_print_fn_t old_print;
	struct json j;
	int err;

	snprintf(env.root, sizeof(env.root), "%s", PR_ROOT_TEMPLATE);
	if (!mkdtemp(env.root)) {
		fprintf(stderr, "prepare: mkdtemp %s: %s\n", env.root, strerror(errno));
		return 1;
	}

	old_print = libbpf_set_print(oracle_capture_warning);
	json_init(&j, stdout);
	json_obj_begin(&j, NULL);
	oracle_meta(&j, &meta);
	err = prepare_json(&j, &env);
	err = err ?: pin_json(&j, &env);
	err = err ?: insns_json(&j, &env);
	err = err ?: log_json(&j, &env);
	err = err ?: close_json(&j, &env);
	if (!err) {
		json_obj_end(&j);
		fputc('\n', stdout);
	}
	libbpf_set_print(old_print);
	nftw(env.root, remove_entry, 8, FTW_DEPTH | FTW_PHYS);
	if (err)
		fprintf(stderr, "prepare: %s\n", strerror(err < 0 ? -err : EINVAL));
	return err != 0;
}
