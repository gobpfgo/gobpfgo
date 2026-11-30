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
#include <sys/syscall.h>
#include <unistd.h>

#define PH_OBJECT "prog_handlers.bpf.o"

/* The section names the handlers register. */
#define PH_EXACT_SEC "gobpfgo_handler"
#define PH_SLASH_SEC "gobpfgo_handler/"
#define PH_PLUS_SEC "gobpfgo_handler+"
#define PH_TP_SEC "tp/"
#define PH_XDP_SEC "gobpfgo_xdp"

/* The programs of PH_OBJECT; every one starts disabled. */
#define PH_EXACT_PROG "handler_exact"
#define PH_SLASH_PROG "handler_slash"
#define PH_OTHER_PROG "handler_other"
#define PH_BUILTIN_PROG "handler_builtin"
#define PH_XDP_PROG "handler_xdp"

/* The slots of the counts map handler_slash and handler_other count in. */
#define PH_SLASH_SLOT 1
#define PH_OTHER_SLOT 2

/* How many getpid calls a case makes after an attach. */
#define PH_CALLS 3

/* The loopback interface, which every network namespace has. */
#define PH_LO_IFINDEX 1

/* The cookies tell the handlers apart in the callback log. */
enum ph_cookie {
	PH_COOKIE_EXACT = 1,
	PH_COOKIE_SLASH,
	PH_COOKIE_PLUS,
	PH_COOKIE_FALLBACK,
	PH_COOKIE_TP,
	PH_COOKIE_SETUP_DEVMAP,
	PH_COOKIE_PREPARE_DEVMAP,
	PH_COOKIE_PLAIN,
	PH_COOKIE_SETUP_FAIL,
	PH_COOKIE_PREPARE_FAIL,
	PH_COOKIE_FALLBACK2,
};

/* The callbacks print their calls into ph_log, NULL outside a calls array. */
static struct json *ph_log;

/* op_errno turns a libbpf return value into a positive errno, 0 for success. */
static int32_t op_errno(int ret) {
	return ret < 0 ? -ret : 0;
}

/* calls_begin starts the array key of j that the callbacks print into. */
static void calls_begin(struct json *j, const char *key) {
	json_arr_begin(j, key);
	ph_log = j;
}

/* calls_end ends the array calls_begin started. */
static void calls_end(struct json *j) {
	ph_log = NULL;
	json_arr_end(j);
}

/* call_begin starts the log entry of a call of fn for prog with cookie. */
static void call_begin(const char *fn, const struct bpf_program *prog, long cookie) {
	json_obj_begin_compact(ph_log, NULL);
	json_str(ph_log, "fn", fn);
	json_s64(ph_log, "cookie", cookie);
	json_str(ph_log, "prog", bpf_program__name(prog));
}

/* setup_record logs the program's type and expected attach type. */
static int setup_record(struct bpf_program *prog, long cookie) {
	if (!ph_log)
		return 0;

	call_begin("setup", prog, cookie);
	json_u32(ph_log, "type", bpf_program__type(prog));
	json_u32(ph_log, "expected_attach_type", bpf_program__expected_attach_type(prog));
	json_obj_end(ph_log);
	return 0;
}

/* setup_devmap logs the call and loads the program for a devmap. */
static int setup_devmap(struct bpf_program *prog, long cookie) {
	setup_record(prog, cookie);
	return bpf_program__set_expected_attach_type(prog, BPF_XDP_DEVMAP);
}

/* setup_fail logs the call and fails it with EDOM. */
static int setup_fail(struct bpf_program *prog, long cookie) {
	setup_record(prog, cookie);
	return -EDOM;
}

/* prepare_record logs the load settings the callback receives. */
static int prepare_record(struct bpf_program *prog, struct bpf_prog_load_opts *opts, long cookie) {
	if (!ph_log)
		return 0;

	call_begin("prepare", prog, cookie);
	json_u32(ph_log, "expected_attach_type", opts->expected_attach_type);
	json_u32(ph_log, "prog_flags", opts->prog_flags);
	json_u32(ph_log, "prog_ifindex", opts->prog_ifindex);
	json_bool(ph_log, "kern_version_set", opts->kern_version != 0);
	json_u32(ph_log, "attach_btf_id", opts->attach_btf_id);
	json_u32(ph_log, "attach_prog_fd", opts->attach_prog_fd);
	json_u32(ph_log, "attach_btf_obj_fd", opts->attach_btf_obj_fd);
	json_bool(ph_log, "fd_array", opts->fd_array != NULL);
	json_u32(ph_log, "fd_array_cnt", opts->fd_array_cnt);
	json_u32(ph_log, "log_level", opts->log_level);
	json_bool(ph_log, "log_buf", opts->log_buf != NULL);
	json_u32(ph_log, "log_size", opts->log_size);
	json_obj_end(ph_log);
	return 0;
}

/* prepare_devmap logs the call and loads the program for a devmap. */
static int prepare_devmap(struct bpf_program *prog, struct bpf_prog_load_opts *opts, long cookie) {
	prepare_record(prog, opts, cookie);
	opts->expected_attach_type = BPF_XDP_DEVMAP;
	return 0;
}

/* prepare_fail logs the call and fails it with ERANGE. */
static int prepare_fail(struct bpf_program *prog, struct bpf_prog_load_opts *opts, long cookie) {
	prepare_record(prog, opts, cookie);
	return -ERANGE;
}

/* attach_record logs an attach call. */
static void attach_record(const struct bpf_program *prog, long cookie) {
	if (!ph_log)
		return;

	call_begin("attach", prog, cookie);
	json_obj_end(ph_log);
}

/* attach_tp attaches prog to the syscalls tracepoint name. */
static int attach_tp(const struct bpf_program *prog, const char *name, struct bpf_link **link) {
	*link = bpf_program__attach_tracepoint(prog, "syscalls", name);
	return *link ? 0 : -errno;
}

/*
 * attach_section attaches prog to the syscalls tracepoint its section
 * names after the last '/', and returns no link for a section without one.
 */
static int attach_section(const struct bpf_program *prog, long cookie, struct bpf_link **link) {
	const char *slash = strrchr(bpf_program__section_name(prog), '/');

	attach_record(prog, cookie);
	*link = NULL;
	if (!slash)
		return 0;
	return attach_tp(prog, slash + 1, link);
}

/* attach_getpid attaches prog to sys_enter_getpid, whatever its section. */
static int attach_getpid(const struct bpf_program *prog, long cookie, struct bpf_link **link) {
	attach_record(prog, cookie);
	return attach_tp(prog, "sys_enter_getpid", link);
}

/* register_handler registers a handler for sec with cookie and callbacks. */
static int register_handler(const char *sec, enum bpf_prog_type type, enum bpf_attach_type attach_type, long cookie, libbpf_prog_setup_fn_t setup, libbpf_prog_prepare_load_fn_t prepare, libbpf_prog_attach_fn_t attach) {
	LIBBPF_OPTS(libbpf_prog_handler_opts, opts, .cookie = cookie, .prog_setup_fn = setup, .prog_prepare_load_fn = prepare, .prog_attach_fn = attach);

	return libbpf_register_prog_handler(sec, type, attach_type, &opts);
}

/* open_object opens PH_OBJECT from the progs directory dir. */
static struct bpf_object *open_object(const char *dir) {
	char path[PATH_MAX];

	snprintf(path, sizeof(path), "%s/%s", dir, PH_OBJECT);
	return bpf_object__open_file(path, NULL);
}

static struct bpf_program *find_prog(struct bpf_object *obj, const char *name) {
	return bpf_object__find_program_by_name(obj, name);
}

/* programs_json prints what the open gave each program of obj. */
static void programs_json(struct json *j, struct bpf_object *obj) {
	struct bpf_program *prog;

	json_arr_begin(j, "programs");
	bpf_object__for_each_program(prog, obj) {
		json_obj_begin_compact(j, NULL);
		json_str(j, "name", bpf_program__name(prog));
		json_str(j, "section", bpf_program__section_name(prog));
		json_u32(j, "type", bpf_program__type(prog));
		json_u32(j, "expected_attach_type", bpf_program__expected_attach_type(prog));
		json_u32(j, "flags", bpf_program__flags(prog));
		json_obj_end(j);
	}
	json_arr_end(j);
}

/*
 * open_json opens PH_OBJECT under key and prints the callback calls of the
 * open, its errno and libbpf's first warning, and the programs of an
 * object that opened, which it returns, or NULL.
 */
static struct bpf_object *open_json(struct json *j, const char *dir, const char *key) {
	struct bpf_object *obj;
	int err;

	json_obj_begin(j, key);
	oracle_warning_reset();
	calls_begin(j, "calls");
	obj = open_object(dir);
	err = obj ? 0 : errno;
	calls_end(j);
	json_s32(j, "open_errno", err);
	json_str(j, "warning", oracle_first_warning());
	if (obj)
		programs_json(j, obj);
	json_obj_end(j);
	return obj;
}

/* open_close_json opens PH_OBJECT as open_json does and closes it. */
static void open_close_json(struct json *j, const char *dir, const char *key) {
	bpf_object__close(open_json(j, dir, key));
}

/*
 * register_case_json registers an exact, a slash and a plus handler, the
 * last without options, and a fallback handler, tries a second fallback
 * handler, and opens the object; then it unregisters the handlers one by
 * one, opening the object after each, tries ids no handler has and
 * registers one more handler, whose id follows the last one.
 */
static int register_case_json(struct json *j, const char *dir) {
	int exact, slash, plus, fallback, next;

	exact    = register_handler(PH_EXACT_SEC, BPF_PROG_TYPE_TRACEPOINT, 0, PH_COOKIE_EXACT, setup_record, NULL, NULL);
	slash    = register_handler(PH_SLASH_SEC, BPF_PROG_TYPE_TRACEPOINT, 0, PH_COOKIE_SLASH, setup_record, NULL, NULL);
	plus     = libbpf_register_prog_handler(PH_PLUS_SEC, BPF_PROG_TYPE_KPROBE, 0, NULL);
	fallback = register_handler(NULL, BPF_PROG_TYPE_TRACEPOINT, 0, PH_COOKIE_FALLBACK, setup_record, NULL, NULL);
	if (exact < 0 || slash < 0 || plus < 0 || fallback < 0)
		return -EINVAL;

	json_obj_begin(j, "register");
	json_obj_begin_compact(j, "ids");
	json_s32(j, "exact", exact);
	json_s32(j, "slash", slash);
	json_s32(j, "plus", plus);
	json_s32(j, "fallback", fallback);
	json_obj_end(j);
	json_s32(j, "second_fallback_errno", op_errno(register_handler(NULL, BPF_PROG_TYPE_KPROBE, 0, PH_COOKIE_FALLBACK2, NULL, NULL, NULL)));
	open_close_json(j, dir, "all");
	json_s32(j, "unregister_exact_errno", op_errno(libbpf_unregister_prog_handler(exact)));
	open_close_json(j, dir, "without_exact");
	json_s32(j, "unregister_slash_errno", op_errno(libbpf_unregister_prog_handler(slash)));
	open_close_json(j, dir, "without_slash");
	json_s32(j, "unregister_plus_errno", op_errno(libbpf_unregister_prog_handler(plus)));
	open_close_json(j, dir, "without_plus");
	json_s32(j, "unregister_fallback_errno", op_errno(libbpf_unregister_prog_handler(fallback)));
	open_close_json(j, dir, "without_fallback");
	json_s32(j, "unregister_zero_errno", op_errno(libbpf_unregister_prog_handler(0)));
	json_s32(j, "unregister_negative_errno", op_errno(libbpf_unregister_prog_handler(-1)));
	json_s32(j, "unregister_again_errno", op_errno(libbpf_unregister_prog_handler(exact)));
	json_s32(j, "unregister_unknown_errno", op_errno(libbpf_unregister_prog_handler(INT_MAX)));
	next = libbpf_register_prog_handler(PH_XDP_SEC, BPF_PROG_TYPE_XDP, BPF_XDP, NULL);
	json_s32(j, "next_id", next);
	json_s32(j, "unregister_next_errno", op_errno(libbpf_unregister_prog_handler(next)));
	json_obj_end(j);
	return 0;
}

/*
 * order_case_json registers the plus handler before the exact one, so it
 * matches handler_exact, which both match, and opens the object.
 */
static int order_case_json(struct json *j, const char *dir) {
	int plus, exact;

	plus  = libbpf_register_prog_handler(PH_PLUS_SEC, BPF_PROG_TYPE_KPROBE, 0, NULL);
	exact = register_handler(PH_EXACT_SEC, BPF_PROG_TYPE_TRACEPOINT, 0, PH_COOKIE_EXACT, setup_record, NULL, NULL);
	if (plus < 0 || exact < 0)
		return -EINVAL;

	json_obj_begin(j, "order");
	open_close_json(j, dir, "plus_first");
	json_obj_end(j);
	libbpf_unregister_prog_handler(exact);
	libbpf_unregister_prog_handler(plus);
	return 0;
}

/*
 * override_case_json registers a "tp/" handler, which takes handler_builtin
 * from libbpf's tp+ entry, opens the object, unregisters the handler and
 * opens it again.
 */
static int override_case_json(struct json *j, const char *dir) {
	int tp = register_handler(PH_TP_SEC, BPF_PROG_TYPE_KPROBE, 0, PH_COOKIE_TP, setup_record, NULL, NULL);

	if (tp < 0)
		return -EINVAL;

	json_obj_begin(j, "override");
	open_close_json(j, dir, "registered");
	json_s32(j, "unregister_errno", op_errno(libbpf_unregister_prog_handler(tp)));
	open_close_json(j, dir, "unregistered");
	json_obj_end(j);
	return 0;
}

/* attach_errno returns the errno of bpf_program__attach, 0 for a link it destroys. */
static int32_t attach_errno(struct bpf_program *prog) {
	struct bpf_link *link = bpf_program__attach(prog);

	if (!link)
		return errno;
	bpf_link__destroy(link);
	return 0;
}

/*
 * set_type_case_json registers an exact handler and a fallback handler,
 * both with an attach callback, and an xdp handler without one, opens the
 * object and attaches the unloaded programs, before and after
 * bpf_program__set_type gives handler_exact and handler_other another
 * type: the exact handler is dropped, the fallback handler kept.
 */
static int set_type_case_json(struct json *j, const char *dir) {
	int exact, fallback, xdp;
	struct bpf_object *obj;

	exact    = register_handler(PH_EXACT_SEC, BPF_PROG_TYPE_TRACEPOINT, 0, PH_COOKIE_EXACT, NULL, NULL, attach_section);
	fallback = register_handler(NULL, BPF_PROG_TYPE_TRACEPOINT, 0, PH_COOKIE_FALLBACK, NULL, NULL, attach_getpid);
	xdp      = libbpf_register_prog_handler(PH_XDP_SEC, BPF_PROG_TYPE_XDP, BPF_XDP, NULL);
	obj      = open_object(dir);
	if (exact < 0 || fallback < 0 || xdp < 0 || !obj)
		return -EINVAL;

	json_obj_begin(j, "set_type");
	json_s32(j, "exact_unloaded_errno", attach_errno(find_prog(obj, PH_EXACT_PROG)));
	json_s32(j, "exact_set_type_errno", op_errno(bpf_program__set_type(find_prog(obj, PH_EXACT_PROG), BPF_PROG_TYPE_KPROBE)));
	json_s32(j, "exact_retyped_errno", attach_errno(find_prog(obj, PH_EXACT_PROG)));
	json_s32(j, "other_unloaded_errno", attach_errno(find_prog(obj, PH_OTHER_PROG)));
	json_s32(j, "other_set_type_errno", op_errno(bpf_program__set_type(find_prog(obj, PH_OTHER_PROG), BPF_PROG_TYPE_KPROBE)));
	json_s32(j, "other_retyped_errno", attach_errno(find_prog(obj, PH_OTHER_PROG)));
	json_s32(j, "builtin_unloaded_errno", attach_errno(find_prog(obj, PH_BUILTIN_PROG)));
	json_s32(j, "xdp_unloaded_errno", attach_errno(find_prog(obj, PH_XDP_PROG)));
	json_obj_end(j);
	bpf_object__close(obj);
	libbpf_unregister_prog_handler(xdp);
	libbpf_unregister_prog_handler(fallback);
	libbpf_unregister_prog_handler(exact);
	return 0;
}

/*
 * load_json turns the program name on, loads obj and prints, under key,
 * the callback calls of the load, its errno and libbpf's first warning.
 */
static int load_json(struct json *j, struct bpf_object *obj, const char *name, const char *key) {
	int err;

	bpf_program__set_autoload(find_prog(obj, name), true);
	json_obj_begin(j, key);
	oracle_warning_reset();
	calls_begin(j, "calls");
	err = bpf_object__load(obj);
	calls_end(j);
	json_s32(j, "errno", op_errno(err));
	json_str(j, "warning", oracle_first_warning());
	json_obj_end(j);
	return err;
}

/*
 * devmap_update_errno puts the XDP program of obj into slot 0 of devmap
 * with the loopback interface and returns the errno. The kernel takes only
 * a program loaded with the BPF_XDP_DEVMAP expected attach type.
 */
static int32_t devmap_update_errno(int devmap, struct bpf_object *obj) {
	struct bpf_devmap_val val = {.ifindex = PH_LO_IFINDEX, .bpf_prog.fd = bpf_program__fd(find_prog(obj, PH_XDP_PROG))};
	__u32 key                 = 0;

	return op_errno(bpf_map_update_elem(devmap, &key, &val, BPF_ANY));
}

/*
 * xdp_case_json registers an xdp handler with cookie and the callbacks,
 * opens the object under key, loads handler_xdp and puts it in devmap,
 * printing the program's expected attach type after the open and the load.
 */
static int xdp_case_json(struct json *j, const char *dir, int devmap, const char *key, long cookie, libbpf_prog_setup_fn_t setup, libbpf_prog_prepare_load_fn_t prepare) {
	int id = register_handler(PH_XDP_SEC, BPF_PROG_TYPE_XDP, BPF_XDP, cookie, setup, prepare, NULL);
	struct bpf_object *obj;

	if (id < 0)
		return -EINVAL;

	json_obj_begin(j, key);
	obj = open_json(j, dir, "open");
	if (obj) {
		json_u32(j, "opened_attach_type", bpf_program__expected_attach_type(find_prog(obj, PH_XDP_PROG)));
		if (!load_json(j, obj, PH_XDP_PROG, "load")) {
			json_u32(j, "loaded_attach_type", bpf_program__expected_attach_type(find_prog(obj, PH_XDP_PROG)));
			json_s32(j, "devmap_errno", devmap_update_errno(devmap, obj));
		}
	}
	json_obj_end(j);
	bpf_object__close(obj);
	libbpf_unregister_prog_handler(id);
	return 0;
}

/*
 * setup_prepare_case_json loads handler_xdp under an xdp handler whose
 * setup callback, then whose prepare callback, gives it BPF_XDP_DEVMAP,
 * which a devmap shows; under one without callbacks, which a devmap
 * refuses; and under ones whose setup and prepare callbacks fail.
 */
static int setup_prepare_case_json(struct json *j, const char *dir) {
	int devmap, err;

	devmap = bpf_map_create(BPF_MAP_TYPE_DEVMAP, "ph_devmap", sizeof(__u32), sizeof(struct bpf_devmap_val), 1, NULL);
	if (devmap < 0)
		return devmap;

	json_obj_begin(j, "setup_prepare");
	err = xdp_case_json(j, dir, devmap, "setup_devmap", PH_COOKIE_SETUP_DEVMAP, setup_devmap, NULL);
	err = err ?: xdp_case_json(j, dir, devmap, "prepare_devmap", PH_COOKIE_PREPARE_DEVMAP, NULL, prepare_devmap);
	err = err ?: xdp_case_json(j, dir, devmap, "plain", PH_COOKIE_PLAIN, NULL, NULL);
	err = err ?: xdp_case_json(j, dir, devmap, "setup_fail", PH_COOKIE_SETUP_FAIL, setup_fail, NULL);
	err = err ?: xdp_case_json(j, dir, devmap, "prepare_fail", PH_COOKIE_PREPARE_FAIL, NULL, prepare_fail);
	json_obj_end(j);
	close(devmap);
	return err;
}

/* target_self limits the counting programs of obj to this process. */
static void target_self(struct bpf_object *obj) {
	__u32 key = 0, tgid = getpid();

	bpf_map__update_elem(bpf_object__find_map_by_name(obj, "target_tgid"), &key, sizeof(key), &tgid, sizeof(tgid), BPF_ANY);
}

/* counted reports whether counts[slot] of obj reached PH_CALLS. */
static bool counted(struct bpf_object *obj, __u32 slot) {
	__u64 value = 0;

	bpf_map__lookup_elem(bpf_object__find_map_by_name(obj, "counts"), &slot, sizeof(slot), &value, sizeof(value), 0);
	return value >= PH_CALLS;
}

/*
 * attach_json attaches the program name of obj under key, printing the
 * callback calls and the errno, and for a link, after PH_CALLS getpid
 * calls, whether the program counted them in slot.
 */
static void attach_json(struct json *j, struct bpf_object *obj, const char *name, const char *key, __u32 slot) {
	struct bpf_link *link;
	int err;

	json_obj_begin(j, key);
	calls_begin(j, "calls");
	link = bpf_program__attach(find_prog(obj, name));
	err  = link ? 0 : errno;
	calls_end(j);
	json_s32(j, "errno", err);
	if (link) {
		for (int i = 0; i < PH_CALLS; i++)
			syscall(SYS_getpid);
		json_bool(j, "counted", counted(obj, slot));
		bpf_link__destroy(link);
	}
	json_obj_end(j);
}

/*
 * attach_case_json registers the exact and slash handlers with
 * attach_section, loads handler_exact and handler_slash and attaches both:
 * handler_exact's section names no tracepoint, so the callback returns no
 * link, and handler_slash counts this process's getpid calls.
 */
static int attach_case_json(struct json *j, const char *dir) {
	int exact, slash;
	struct bpf_object *obj;

	exact = register_handler(PH_EXACT_SEC, BPF_PROG_TYPE_TRACEPOINT, 0, PH_COOKIE_EXACT, NULL, NULL, attach_section);
	slash = register_handler(PH_SLASH_SEC, BPF_PROG_TYPE_TRACEPOINT, 0, PH_COOKIE_SLASH, NULL, NULL, attach_section);
	obj   = open_object(dir);
	if (exact < 0 || slash < 0 || !obj)
		return -EINVAL;

	json_obj_begin(j, "attach");
	bpf_program__set_autoload(find_prog(obj, PH_EXACT_PROG), true);
	if (!load_json(j, obj, PH_SLASH_PROG, "load")) {
		target_self(obj);
		attach_json(j, obj, PH_EXACT_PROG, "exact", 0);
		attach_json(j, obj, PH_SLASH_PROG, "slash", PH_SLASH_SLOT);
	}
	json_obj_end(j);
	bpf_object__close(obj);
	libbpf_unregister_prog_handler(slash);
	libbpf_unregister_prog_handler(exact);
	return 0;
}

/*
 * fallback_case_json opens the object under a fallback handler, which
 * matches handler_other, and unregisters it: the load runs no prepare
 * callback and the attach returns EOPNOTSUPP. A second fallback handler
 * then serves the program, which libbpf points at the single fallback
 * slot, and its attach callback attaches it.
 */
static int fallback_case_json(struct json *j, const char *dir) {
	int first, second;
	struct bpf_object *obj;

	first = register_handler(NULL, BPF_PROG_TYPE_TRACEPOINT, 0, PH_COOKIE_FALLBACK, NULL, prepare_record, attach_getpid);
	obj   = open_object(dir);
	if (first < 0 || !obj)
		return -EINVAL;

	json_obj_begin(j, "fallback");
	json_s32(j, "unregister_errno", op_errno(libbpf_unregister_prog_handler(first)));
	if (!load_json(j, obj, PH_OTHER_PROG, "load")) {
		target_self(obj);
		attach_json(j, obj, PH_OTHER_PROG, "unregistered", PH_OTHER_SLOT);
		second = register_handler(NULL, BPF_PROG_TYPE_KPROBE, 0, PH_COOKIE_FALLBACK2, NULL, NULL, attach_getpid);
		json_s32(j, "register_errno", op_errno(second));
		attach_json(j, obj, PH_OTHER_PROG, "registered", PH_OTHER_SLOT);
		libbpf_unregister_prog_handler(second);
	}
	json_obj_end(j);
	bpf_object__close(obj);
	return 0;
}

/*
 * oracle_prog_handlers prints what custom section handlers do to
 * prog_handlers.bpf.o from the progs directory dir: the matching rules and
 * registration order, the registration and unregistration errnos, the
 * override of a table entry, bpf_program__set_type, and, loading and
 * attaching as root, the setup, prepare and attach callbacks and a
 * program that matched an unregistered fallback handler.
 */
int oracle_prog_handlers(const char *dir) {
	struct oracle_meta meta = {.case_name = "prog-handlers", .commit = true, .version = true};
	libbpf_print_fn_t old_print;
	struct json j;
	int err;

	json_init(&j, stdout);
	json_obj_begin(&j, NULL);
	oracle_meta(&j, &meta);
	json_str(&j, "object", PH_OBJECT);
	old_print = libbpf_set_print(oracle_capture_warning);
	err       = register_case_json(&j, dir);
	err       = err ?: order_case_json(&j, dir);
	err       = err ?: override_case_json(&j, dir);
	err       = err ?: set_type_case_json(&j, dir);
	err       = err ?: setup_prepare_case_json(&j, dir);
	err       = err ?: attach_case_json(&j, dir);
	err       = err ?: fallback_case_json(&j, dir);
	libbpf_set_print(old_print);
	if (!err) {
		json_obj_end(&j);
		fputc('\n', stdout);
	}
	if (err)
		fprintf(stderr, "prog-handlers: %s\n", strerror(err < 0 ? -err : EINVAL));
	return err != 0;
}
