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

#define CL_OBJECT "load_strategy.bpf.o"

/* The AUTO, MANUAL, DISABLED and verifier-refused programs of CL_OBJECT. */
#define CL_AUTO_PROG "xdp_auto"
#define CL_MANUAL_PROG "tp_manual"
#define CL_DISABLED_PROG "xdp_disabled"
#define CL_REFUSED_PROG "xdp_rejected"

/* The size of the kernel log buffers of the log cases. */
#define CL_LOG_SIZE 65536

/*
 * Text the verifier log holds on every supported kernel: the statistics
 * line of a verified program, and the refusal of BPF_F_SLEEPABLE for a
 * program type that cannot sleep.
 */
#define CL_PROG_LOG_MARK "processed "
#define CL_SLEEPABLE_MARK "sleepable"

/* The loopback interface, which every network namespace has. */
#define CL_LO_IFINDEX 1

/* op_errno turns a libbpf return value into a positive errno, 0 for success. */
static int32_t op_errno(int ret) {
	return ret < 0 ? -ret : 0;
}

/* open_object opens CL_OBJECT from the progs directory dir. */
static struct bpf_object *open_object(const char *dir) {
	char path[PATH_MAX];

	snprintf(path, sizeof(path), "%s/%s", dir, CL_OBJECT);
	return bpf_object__open_file(path, NULL);
}

static struct bpf_program *find_prog(struct bpf_object *obj, const char *name) {
	return bpf_object__find_program_by_name(obj, name);
}

/* prog_id returns the kernel id of the program fd refers to, or 0. */
static __u32 prog_id(int fd) {
	struct bpf_prog_info info = {};
	__u32 len                 = sizeof(info);

	if (fd < 0 || bpf_prog_get_info_by_fd(fd, &info, &len))
		return 0;
	return info.id;
}

/*
 * clone_json prints, under key, the errno of a clone that returned fd and,
 * for a descriptor, the kernel's type and name of the program, whether it
 * has BTF and how many line records it has.
 */
static void clone_json(struct json *j, const char *key, int fd) {
	struct bpf_prog_info info = {};
	__u32 len                 = sizeof(info);

	json_obj_begin_compact(j, key);
	json_s32(j, "errno", op_errno(fd));
	if (fd >= 0 && !bpf_prog_get_info_by_fd(fd, &info, &len)) {
		json_u32(j, "type", info.type);
		json_str(j, "name", info.name);
		json_bool(j, "has_btf", info.btf_id != 0);
		json_u32(j, "nr_line_info", info.nr_line_info);
	}
	json_obj_end(j);
}

/* close_fd closes fd when it is a descriptor. */
static void close_fd(int fd) {
	if (fd >= 0)
		close(fd);
}

/*
 * The descriptors the clone case keeps until the object is closed: two
 * clones of xdp_auto after the prepare, one of tp_manual, one of
 * xdp_disabled and one of xdp_auto after the load.
 */
struct cl_clones {
	int first, second, manual, disabled, loaded;
};

/*
 * prepared_clones_json clones after the prepare: xdp_auto twice, printing
 * whether the two descriptors and programs differ and whether xdp_auto got
 * a descriptor of its own, then tp_manual, which bpf_program__load loads
 * after it, and xdp_disabled.
 */
static void prepared_clones_json(struct json *j, struct bpf_object *obj, struct cl_clones *c) {
	struct bpf_program *autop = find_prog(obj, CL_AUTO_PROG), *manual = find_prog(obj, CL_MANUAL_PROG);

	c->first = bpf_program__clone(autop, NULL);
	clone_json(j, "first", c->first);
	c->second = bpf_program__clone(autop, NULL);
	clone_json(j, "second", c->second);
	json_bool(j, "distinct", c->first != c->second && prog_id(c->first) != prog_id(c->second));
	json_bool(j, "auto_loaded", bpf_program__fd(autop) >= 0);
	c->manual = bpf_program__clone(manual, NULL);
	clone_json(j, "manual", c->manual);
	json_s32(j, "manual_load_errno", op_errno(bpf_program__load(manual)));
	json_bool(j, "manual_loaded", bpf_program__fd(manual) >= 0);
	c->disabled = bpf_program__clone(find_prog(obj, CL_DISABLED_PROG), NULL);
	clone_json(j, "disabled", c->disabled);
}

/*
 * loaded_clone_json loads the object after the clones, prints the errno
 * and whether xdp_auto has a descriptor of its own, and clones xdp_auto
 * again.
 */
static void loaded_clone_json(struct json *j, struct bpf_object *obj, struct cl_clones *c) {
	struct bpf_program *autop = find_prog(obj, CL_AUTO_PROG);

	json_s32(j, "load_errno", op_errno(bpf_object__load(obj)));
	json_bool(j, "auto_loaded_after_load", bpf_program__fd(autop) >= 0);
	c->loaded = bpf_program__clone(autop, NULL);
	clone_json(j, "after_load", c->loaded);
	json_bool(j, "after_load_distinct", c->loaded != bpf_program__fd(autop) && prog_id(c->loaded) != prog_id(bpf_program__fd(autop)));
}

/* close_clones closes every descriptor in c. */
static void close_clones(const struct cl_clones *c) {
	close_fd(c->first);
	close_fd(c->second);
	close_fd(c->manual);
	close_fd(c->disabled);
	close_fd(c->loaded);
}

/*
 * clone_case_json clones xdp_auto before the prepare, then the programs of
 * prepared_clones_json and loaded_clone_json, closes the object and prints
 * whether the first clone still refers to a program, which the caller
 * owns, before it closes the clones.
 */
static int clone_case_json(struct json *j, const char *dir) {
	struct cl_clones c = {-1, -1, -1, -1, -1};
	struct bpf_object *obj;

	obj = open_object(dir);
	if (!obj)
		return -errno;

	json_obj_begin(j, "clone");
	json_str(j, "object", CL_OBJECT);
	json_s32(j, "before_prepare_errno", op_errno(bpf_program__clone(find_prog(obj, CL_AUTO_PROG), NULL)));
	json_s32(j, "prepare_errno", op_errno(bpf_object__prepare(obj)));
	prepared_clones_json(j, obj, &c);
	loaded_clone_json(j, obj, &c);
	bpf_object__close(obj);
	json_bool(j, "clone_kept_after_close", prog_id(c.first) != 0);
	json_obj_end(j);
	close_clones(&c);
	return 0;
}

/* The program's own log buffer and the buffer passed to the clone. */
static char cl_prog_log[CL_LOG_SIZE], cl_clone_log[CL_LOG_SIZE];

/* clone_with clears cl_clone_log and clones prog with opts, which may be NULL. */
static int clone_with(struct bpf_program *prog, const struct bpf_prog_load_opts *opts) {
	memset(cl_clone_log, 0, sizeof(cl_clone_log));
	return bpf_program__clone(prog, opts);
}

/*
 * logged_json prints, under key, the errno of a clone that returned fd,
 * whether the clone's buffer holds text and whether it holds mark, and
 * whether the program's own buffer is still empty, then closes fd.
 */
static void logged_json(struct json *j, const char *key, int fd, const char *mark) {
	json_obj_begin_compact(j, key);
	json_s32(j, "errno", op_errno(fd));
	json_bool(j, "log_written", cl_clone_log[0] != '\0');
	json_bool(j, "log_has_mark", strstr(cl_clone_log, mark) != NULL);
	json_bool(j, "prog_log_written", cl_prog_log[0] != '\0');
	json_obj_end(j);
	close_fd(fd);
}

/*
 * log_case_json gives xdp_auto a log buffer of its own at level 1 and
 * prepares the object. It clones xdp_auto without options, which leaves
 * that buffer alone, and with the clone's buffer at level 1; xdp_rejected,
 * which the verifier refuses, with the buffer at level 0, which the failed
 * load retries at level 1; xdp_auto with a buffer and no size; and
 * xdp_auto with BPF_F_SLEEPABLE, which an XDP program cannot take, with
 * the buffer at level 0.
 */
static int log_case_json(struct json *j, const char *dir) {
	LIBBPF_OPTS(bpf_prog_load_opts, level, .log_buf = cl_clone_log, .log_size = sizeof(cl_clone_log), .log_level = 1);
	LIBBPF_OPTS(bpf_prog_load_opts, retry, .log_buf = cl_clone_log, .log_size = sizeof(cl_clone_log));
	LIBBPF_OPTS(bpf_prog_load_opts, no_size, .log_buf = cl_clone_log);
	LIBBPF_OPTS(bpf_prog_load_opts, sleepable, .prog_flags = BPF_F_SLEEPABLE, .log_buf = cl_clone_log, .log_size = sizeof(cl_clone_log));
	struct bpf_program *autop;
	struct bpf_object *obj;

	obj = open_object(dir);
	if (!obj)
		return -errno;

	autop = find_prog(obj, CL_AUTO_PROG);
	memset(cl_prog_log, 0, sizeof(cl_prog_log));
	json_obj_begin(j, "log");
	json_s32(j, "set_log_buf_errno", op_errno(bpf_program__set_log_buf(autop, cl_prog_log, sizeof(cl_prog_log))));
	json_s32(j, "set_log_level_errno", op_errno(bpf_program__set_log_level(autop, 1)));
	json_s32(j, "prepare_errno", op_errno(bpf_object__prepare(obj)));
	logged_json(j, "default", clone_with(autop, NULL), CL_PROG_LOG_MARK);
	logged_json(j, "level", clone_with(autop, &level), CL_PROG_LOG_MARK);
	logged_json(j, "refused", clone_with(find_prog(obj, CL_REFUSED_PROG), &retry), CL_PROG_LOG_MARK);
	logged_json(j, "no_size", clone_with(autop, &no_size), CL_PROG_LOG_MARK);
	logged_json(j, "sleepable", clone_with(autop, &sleepable), CL_SLEEPABLE_MARK);
	json_obj_end(j);
	bpf_object__close(obj);
	return 0;
}

/*
 * devmap_update_errno puts the XDP program fd into slot 0 of devmap with
 * the loopback interface and returns the errno. The kernel takes only a
 * program loaded with the BPF_XDP_DEVMAP expected attach type.
 */
static int32_t devmap_update_errno(int devmap, int fd) {
	struct bpf_devmap_val val = {.ifindex = CL_LO_IFINDEX, .bpf_prog.fd = fd};
	__u32 key                 = 0;

	return op_errno(bpf_map_update_elem(devmap, &key, &val, BPF_ANY));
}

/*
 * override_case_json prepares the object and clones xdp_auto with its own
 * expected attach type, BPF_XDP, and with BPF_XDP_DEVMAP, printing the
 * errnos and whether a devmap takes each, and with both an attach program
 * and an attach BTF object descriptor, which the load refuses.
 */
static int override_case_json(struct json *j, const char *dir) {
	LIBBPF_OPTS(bpf_prog_load_opts, devmap_opts, .expected_attach_type = BPF_XDP_DEVMAP);
	LIBBPF_OPTS(bpf_prog_load_opts, both_fds, .attach_prog_fd = 1, .attach_btf_obj_fd = 1);
	struct bpf_program *autop;
	struct bpf_object *obj;
	int devmap, plain, devmap_prog;

	devmap = bpf_map_create(BPF_MAP_TYPE_DEVMAP, "cl_devmap", sizeof(__u32), sizeof(struct bpf_devmap_val), 1, NULL);
	if (devmap < 0)
		return devmap;

	obj = open_object(dir);
	if (!obj) {
		close(devmap);
		return -errno;
	}

	autop = find_prog(obj, CL_AUTO_PROG);
	json_obj_begin(j, "override");
	json_s32(j, "prepare_errno", op_errno(bpf_object__prepare(obj)));
	plain = bpf_program__clone(autop, NULL);
	json_s32(j, "default_errno", op_errno(plain));
	json_s32(j, "default_devmap_errno", devmap_update_errno(devmap, plain));
	devmap_prog = bpf_program__clone(autop, &devmap_opts);
	json_s32(j, "devmap_errno", op_errno(devmap_prog));
	json_s32(j, "devmap_devmap_errno", devmap_update_errno(devmap, devmap_prog));
	json_s32(j, "both_fds_errno", op_errno(bpf_program__clone(autop, &both_fds)));
	json_obj_end(j);
	close_fd(plain);
	close_fd(devmap_prog);
	bpf_object__close(obj);
	close(devmap);
	return 0;
}

/*
 * oracle_clone prints how bpf_program__clone loads the programs of
 * load_strategy.bpf.o from the progs directory dir: before the prepare,
 * after it, for each load strategy, and after the load and the close; with
 * log buffers and levels; and with expected attach type and attach
 * descriptor overrides. It needs root: it prepares and loads.
 */
int oracle_clone(const char *dir) {
	struct oracle_meta meta = {.case_name = "clone", .commit = true, .version = true};
	struct json j;
	int err;

	json_init(&j, stdout);
	json_obj_begin(&j, NULL);
	oracle_meta(&j, &meta);
	err = clone_case_json(&j, dir);
	err = err ?: log_case_json(&j, dir);
	err = err ?: override_case_json(&j, dir);
	if (!err) {
		json_obj_end(&j);
		fputc('\n', stdout);
	}
	if (err)
		fprintf(stderr, "clone: %s\n", strerror(err < 0 ? -err : EINVAL));
	return err != 0;
}
