// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include "oracle.h"

#include "bpf.h"
#include "libbpf.h"

#include <linux/bpf.h>
#include <linux/magic.h>

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <unistd.h>

/* The objects of the scenario, in the progs directory. */
#define SA_LINK_OBJECT "struct_ops_link.bpf.o"
#define SA_MAP_OBJECT "struct_ops.bpf.o"
#define SA_MISSING_OBJECT "struct_ops_missing.bpf.o"
#define SA_TCP_OPS_OBJECT "struct_ops_tcp_ops.bpf.o"

#define TCP_CA_LIST "/proc/sys/net/ipv4/tcp_available_congestion_control"

/* The congestion controls the scenario lists are the fixtures', by prefix. */
#define SA_CC_PREFIX "gobpfgo_"
#define SA_MAX_CCS 16

/* The connect counts of struct_ops_tcp_ops.bpf.o, one per map. */
#define SA_CONNECT_COUNTS 2

/* The cgroup v2 mounts the scenario makes its cgroup under. */
static const char *const cgroup_roots[] = {"/sys/fs/cgroup", "/sys/fs/cgroup/unified"};

/*
 * struct sa_ctx holds the loaded objects, the object whose load fails, the
 * errno of the bpf_tcp_ops object's load, and the cgroup the scenario
 * attaches to, by path, descriptor and id.
 */
struct sa_ctx {
	struct bpf_object *link_obj;
	struct bpf_object *map_obj;
	struct bpf_object *missing_obj;
	struct bpf_object *tcp_ops_obj;
	int32_t tcp_ops_load_errno;
	char cgroup[PATH_MAX];
	int cgroup_fd;
	__u64 cgroup_id;
};

/* op_errno turns a libbpf return value into a positive errno, 0 for success. */
static int32_t op_errno(int ret) {
	return ret < 0 ? -ret : 0;
}

/* link_errno is the errno of an attach that returned link. */
static int32_t link_errno(const struct bpf_link *link) {
	return link ? 0 : errno;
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

/* map_by_id returns the name of the map of obj the kernel knows by id, or NULL. */
static const char *map_by_id(struct bpf_object *obj, __u32 id) {
	struct bpf_map *map;

	if (!obj)
		return NULL;

	bpf_object__for_each_map(map, obj) {
		struct bpf_map_info info = {};
		__u32 len                = sizeof(info);

		if (bpf_map__fd(map) >= 0 && bpf_map_get_info_by_fd(bpf_map__fd(map), &info, &len) == 0 && info.id == id)
			return bpf_map__name(map);
	}
	return NULL;
}

/*
 * link_json prints the map a BPF_STRUCT_OPS link names, by its name in the
 * scenario's objects, and whether the link's cgroup is the scenario's. A
 * link the kernel detached names no map, and a map registered without a
 * link is not a BPF link: both print "".
 */
static void link_json(struct json *j, const struct sa_ctx *ctx, const struct bpf_link *link) {
	struct bpf_link_info info = {};
	__u32 len                 = sizeof(info);
	const char *map           = NULL;

	if (link && bpf_link_get_info_by_fd(bpf_link__fd(link), &info, &len) == 0 && info.type == BPF_LINK_TYPE_STRUCT_OPS && info.struct_ops.map_id) {
		map = map_by_id(ctx->link_obj, info.struct_ops.map_id);
		map = map ?: map_by_id(ctx->tcp_ops_obj, info.struct_ops.map_id);
	}
	json_str(j, "link_map", map ?: "");
	json_bool(j, "in_cgroup", map && info.struct_ops.cgroup_id == ctx->cgroup_id);
}

static int compare_names(const void *a, const void *b) {
	return strcmp(*(const char *const *)a, *(const char *const *)b);
}

/* ccs_json prints the fixtures' congestion controls the kernel lists, sorted. */
static void ccs_json(struct json *j) {
	char buf[4096], *tok, *save, *names[SA_MAX_CCS];
	FILE *f = fopen(TCP_CA_LIST, "re");
	size_t n, count = 0, i;

	if (!f) {
		perror(TCP_CA_LIST);
		exit(1);
	}
	n = fread(buf, 1, sizeof(buf) - 1, f);
	fclose(f);
	buf[n] = '\0';

	for (tok = strtok_r(buf, " \n", &save); tok && count < SA_MAX_CCS; tok = strtok_r(NULL, " \n", &save)) {
		if (strncmp(tok, SA_CC_PREFIX, strlen(SA_CC_PREFIX)) == 0)
			names[count++] = tok;
	}
	qsort(names, count, sizeof(names[0]), compare_names);

	json_arr_begin_compact(j, "ccs");
	for (i = 0; i < count; i++)
		json_str(j, NULL, names[i]);
	json_arr_end(j);
}

/*
 * step_json prints a step: its name, its errno, the first warning libbpf
 * printed since the step began, the map link names, and the congestion
 * controls the kernel lists after it. It resets the warning for the next
 * step.
 */
static void step_json(struct json *j, const struct sa_ctx *ctx, const char *step, int32_t err, const struct bpf_link *link) {
	json_obj_begin_compact(j, NULL);
	json_str(j, "step", step);
	json_s32(j, "errno", err);
	json_str(j, "warning", oracle_first_warning());
	link_json(j, ctx, link);
	ccs_json(j);
	json_obj_end(j);
	oracle_warning_reset();
}

/* update_step updates link to the map name of obj and prints the step. */
static void update_step(struct json *j, const struct sa_ctx *ctx, const char *step, struct bpf_link *link, struct bpf_object *obj, const char *name) {
	int32_t err = op_errno(bpf_link__update_map(link, find_map(obj, name)));

	step_json(j, ctx, step, err, link);
}

/* destroy_step destroys link and prints the step, with no link left. */
static void destroy_step(struct json *j, const struct sa_ctx *ctx, const char *step, struct bpf_link *link) {
	step_json(j, ctx, step, op_errno(bpf_link__destroy(link)), NULL);
}

/*
 * update_json runs the bpf_link__update_map steps: it attaches
 * gobpfgo_cc_link through a link, updates the link to gobpfgo_cc_link2 and
 * back, then to a map that is not struct_ops, a map without a descriptor
 * and a map without BPF_F_LINK, which the value write registers and the
 * kernel then refuses; it deletes that map's value, which unregisters it,
 * updates the link of a map registered without a link, detaches the link
 * in the kernel and updates it once more.
 */
static void update_json(struct json *j, const struct sa_ctx *ctx) {
	struct bpf_link *link, *reg;
	__u32 zero = 0;
	int32_t err;

	json_arr_begin(j, "update");
	link = bpf_map__attach_struct_ops(find_map(ctx->link_obj, "gobpfgo_cc_link"));
	step_json(j, ctx, "attach gobpfgo_cc_link", link_errno(link), link);
	if (!link) {
		json_arr_end(j);
		return;
	}

	update_step(j, ctx, "update to gobpfgo_cc_link2", link, ctx->link_obj, "gobpfgo_cc_link2");
	update_step(j, ctx, "update to gobpfgo_cc_link", link, ctx->link_obj, "gobpfgo_cc_link");
	update_step(j, ctx, "update to a map that is not struct_ops", link, ctx->link_obj, "struct_o.bss");
	update_step(j, ctx, "update to a map without a descriptor", link, ctx->missing_obj, "gobpfgo_cc_bad");
	update_step(j, ctx, "update to a map without BPF_F_LINK", link, ctx->map_obj, "gobpfgo_cc_fl");

	err = op_errno(bpf_map_delete_elem(bpf_map__fd(find_map(ctx->map_obj, "gobpfgo_cc_fl")), &zero));
	step_json(j, ctx, "delete the value of gobpfgo_cc_fl", err, link);

	reg = bpf_map__attach_struct_ops(find_map(ctx->map_obj, "gobpfgo_cc"));
	step_json(j, ctx, "attach gobpfgo_cc without a link", link_errno(reg), reg);
	if (reg) {
		update_step(j, ctx, "update the link of a map without BPF_F_LINK", reg, ctx->link_obj, "gobpfgo_cc_link2");
		destroy_step(j, ctx, "destroy the link of gobpfgo_cc", reg);
	}

	step_json(j, ctx, "detach the link in the kernel", op_errno(bpf_link__detach(link)), link);
	update_step(j, ctx, "update the detached link", link, ctx->link_obj, "gobpfgo_cc_link2");
	destroy_step(j, ctx, "destroy the link", link);
	json_arr_end(j);
}

/* cgroup_attach_step attaches the map name of obj to the cgroup descriptor fd
 * with opts and prints the step. It returns the link, or NULL.
 */
static struct bpf_link *cgroup_attach_step(struct json *j, const struct sa_ctx *ctx, const char *step, struct bpf_object *obj, const char *name, int fd, const struct bpf_cgroup_opts *opts) {
	struct bpf_link *link = bpf_map__attach_cgroup_opts(find_map(obj, name), fd, opts);

	step_json(j, ctx, step, link_errno(link), link);
	return link;
}

/*
 * cgroup_json runs the bpf_map__attach_cgroup_opts steps every kernel can
 * run: the refusals of a map that is not struct_ops, a map without a
 * descriptor, a map without BPF_F_LINK and options with both relative_fd
 * and relative_id, then gobpfgo_cc_link, whose type does not attach to
 * cgroups, to the cgroup and to descriptor -1, destroying any link the
 * kernel makes.
 */
static void cgroup_json(struct json *j, const struct sa_ctx *ctx) {
	LIBBPF_OPTS(bpf_cgroup_opts, both, .relative_fd = 1, .relative_id = 1);
	struct bpf_link *link;

	json_arr_begin(j, "cgroup");
	cgroup_attach_step(j, ctx, "attach a map that is not struct_ops", ctx->link_obj, "struct_o.bss", ctx->cgroup_fd, NULL);
	cgroup_attach_step(j, ctx, "attach a map without a descriptor", ctx->missing_obj, "gobpfgo_cc_bad", ctx->cgroup_fd, NULL);
	cgroup_attach_step(j, ctx, "attach a map without BPF_F_LINK", ctx->map_obj, "gobpfgo_cc", ctx->cgroup_fd, NULL);
	cgroup_attach_step(j, ctx, "attach with relative_fd and relative_id", ctx->link_obj, "gobpfgo_cc_link", ctx->cgroup_fd, &both);

	link = cgroup_attach_step(j, ctx, "attach gobpfgo_cc_link to the cgroup", ctx->link_obj, "gobpfgo_cc_link", ctx->cgroup_fd, NULL);
	if (link)
		destroy_step(j, ctx, "destroy the link of gobpfgo_cc_link", link);

	link = cgroup_attach_step(j, ctx, "attach gobpfgo_cc_link to descriptor -1", ctx->link_obj, "gobpfgo_cc_link", -1, NULL);
	if (link)
		destroy_step(j, ctx, "destroy the link of gobpfgo_cc_link", link);
	json_arr_end(j);
}

/* connect_child moves the calling process into the cgroup at path and
 * connects to addr. It returns the exit status of the child.
 */
static int connect_child(const char *path, const struct sockaddr_in *addr) {
	char procs[PATH_MAX];
	int fd, sock;

	snprintf(procs, sizeof(procs), "%s/cgroup.procs", path);
	fd = open(procs, O_WRONLY | O_CLOEXEC);
	if (fd < 0 || write(fd, "0", 1) != 1)
		return 1;
	close(fd);

	sock = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (sock < 0 || connect(sock, (const struct sockaddr *)addr, sizeof(*addr)) != 0)
		return 2;
	close(sock);
	return 0;
}

/*
 * connect_from_cgroup forks a child that joins the scenario's cgroup and
 * opens a TCP connection to a listener of the parent on loopback, so the
 * connecting socket belongs to the cgroup. It returns 0 when the child
 * connected, and -1 without waiting for a connection when it did not.
 */
static int connect_from_cgroup(const struct sa_ctx *ctx) {
	struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	socklen_t len           = sizeof(addr);
	int ln, conn, status = 0;
	pid_t pid;

	ln = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (ln < 0 || bind(ln, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(ln, 1) != 0 || getsockname(ln, (struct sockaddr *)&addr, &len) != 0) {
		perror("listen");
		exit(1);
	}

	pid = fork();
	if (pid < 0) {
		perror("fork");
		exit(1);
	}
	if (pid == 0)
		_exit(connect_child(ctx->cgroup, &addr));

	waitpid(pid, &status, 0);
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		close(ln);
		return -1;
	}

	/* The child connected, so the connection waits in the backlog. */
	conn = accept(ln, NULL, NULL);
	if (conn >= 0)
		close(conn);
	close(ln);
	return 0;
}

/*
 * connect_step connects from the cgroup and prints the step with the
 * connect counts of struct_ops_tcp_ops.bpf.o, one per map.
 */
static void connect_step(struct json *j, const struct sa_ctx *ctx, const char *step) {
	__u64 counts[SA_CONNECT_COUNTS] = {};
	struct bpf_map *bss             = find_map(ctx->tcp_ops_obj, "struct_o.bss");
	__u32 zero                      = 0;
	int32_t err                     = connect_from_cgroup(ctx) ? EIO : 0;
	size_t i;

	if (!err)
		err = op_errno(bpf_map__lookup_elem(bss, &zero, sizeof(zero), counts, sizeof(counts), 0));

	json_obj_begin_compact(j, NULL);
	json_str(j, "step", step);
	json_s32(j, "errno", err);
	json_arr_begin_compact(j, "connect_calls");
	for (i = 0; i < SA_CONNECT_COUNTS; i++)
		json_u64(j, NULL, counts[i]);
	json_arr_end(j);
	json_obj_end(j);
}

/* link_id returns the kernel id of link, or 0. */
static __u32 link_id(const struct bpf_link *link) {
	struct bpf_link_info info = {};
	__u32 len                 = sizeof(info);

	if (!link || bpf_link_get_info_by_fd(bpf_link__fd(link), &info, &len))
		return 0;
	return info.id;
}

/*
 * tcp_ops_json runs the steps of the bpf_tcp_ops maps, whose type attaches
 * to cgroups, where the kernel has it: the attach without a cgroup; the
 * cgroup link of gobpfgo_tcp_ops and a connect from the cgroup; updates to
 * gobpfgo_tcp_ops2, with a connect, back, and to a map of another type; a
 * link of gobpfgo_tcp_ops2 placed before the first by its id, with a
 * connect both maps see; the refusals of a stale revision and of
 * descriptor -1; and a connect after both links are destroyed.
 */
static void tcp_ops_json(struct json *j, const struct sa_ctx *ctx) {
	LIBBPF_OPTS(bpf_cgroup_opts, stale, .expected_revision = ~0ULL);
	LIBBPF_OPTS(bpf_cgroup_opts, before, .flags = BPF_F_BEFORE | BPF_F_LINK);
	struct bpf_link *link, *first;

	json_s32(j, "tcp_ops_load_errno", ctx->tcp_ops_load_errno);
	json_arr_begin(j, "tcp_ops");
	if (ctx->tcp_ops_load_errno) {
		json_arr_end(j);
		return;
	}

	link = bpf_map__attach_struct_ops(find_map(ctx->tcp_ops_obj, "gobpfgo_tcp_ops"));
	step_json(j, ctx, "attach gobpfgo_tcp_ops without a cgroup", link_errno(link), link);
	if (link)
		destroy_step(j, ctx, "destroy the link of gobpfgo_tcp_ops", link);

	first = cgroup_attach_step(j, ctx, "attach gobpfgo_tcp_ops to the cgroup", ctx->tcp_ops_obj, "gobpfgo_tcp_ops", ctx->cgroup_fd, NULL);
	if (!first) {
		json_arr_end(j);
		return;
	}
	connect_step(j, ctx, "connect from the cgroup");
	update_step(j, ctx, "update to gobpfgo_tcp_ops2", first, ctx->tcp_ops_obj, "gobpfgo_tcp_ops2");
	connect_step(j, ctx, "connect from the cgroup");
	update_step(j, ctx, "update to gobpfgo_tcp_ops", first, ctx->tcp_ops_obj, "gobpfgo_tcp_ops");
	update_step(j, ctx, "update to a map of another type", first, ctx->link_obj, "gobpfgo_cc_link2");

	before.relative_id = link_id(first);
	link               = cgroup_attach_step(j, ctx, "attach gobpfgo_tcp_ops2 before the first link", ctx->tcp_ops_obj, "gobpfgo_tcp_ops2", ctx->cgroup_fd, &before);
	connect_step(j, ctx, "connect from the cgroup");
	cgroup_attach_step(j, ctx, "attach with a stale revision", ctx->tcp_ops_obj, "gobpfgo_tcp_ops2", ctx->cgroup_fd, &stale);
	cgroup_attach_step(j, ctx, "attach gobpfgo_tcp_ops to descriptor -1", ctx->tcp_ops_obj, "gobpfgo_tcp_ops", -1, NULL);
	if (link)
		destroy_step(j, ctx, "destroy the second link", link);
	destroy_step(j, ctx, "destroy the first link", first);
	connect_step(j, ctx, "connect from the cgroup");
	json_arr_end(j);
}

/* load_object opens and loads name from dir and returns the object, or NULL
 * with the load's errno in err.
 */
static struct bpf_object *load_object(const char *dir, const char *name, int32_t *err) {
	struct bpf_object *obj = open_object(dir, name);

	if (!obj) {
		*err = errno;
		return NULL;
	}
	*err = op_errno(bpf_object__load(obj));
	return obj;
}

/* make_cgroup creates the scenario's cgroup under the cgroup v2 mount. */
static int make_cgroup(struct sa_ctx *ctx) {
	struct statfs fs;
	struct stat st;
	size_t i;

	for (i = 0; i < ORACLE_ARRAY_SIZE(cgroup_roots); i++) {
		if (statfs(cgroup_roots[i], &fs) == 0 && fs.f_type == CGROUP2_SUPER_MAGIC)
			break;
	}
	if (i == ORACLE_ARRAY_SIZE(cgroup_roots))
		return -ENOENT;

	snprintf(ctx->cgroup, sizeof(ctx->cgroup), "%s/gobpfgo-oracle-XXXXXX", cgroup_roots[i]);
	if (!mkdtemp(ctx->cgroup))
		return -errno;

	ctx->cgroup_fd = open(ctx->cgroup, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (ctx->cgroup_fd < 0 || fstat(ctx->cgroup_fd, &st) != 0)
		return -errno;

	ctx->cgroup_id = st.st_ino;
	return 0;
}

/* setup loads the scenario's objects and makes its cgroup. */
static int setup(struct sa_ctx *ctx, const char *dir) {
	int32_t err;

	ctx->link_obj = load_object(dir, SA_LINK_OBJECT, &err);
	if (err)
		return -err;

	ctx->map_obj = load_object(dir, SA_MAP_OBJECT, &err);
	if (err)
		return -err;

	ctx->missing_obj = load_object(dir, SA_MISSING_OBJECT, &err);
	if (!ctx->missing_obj || !err)
		return -EINVAL;

	ctx->tcp_ops_obj = load_object(dir, SA_TCP_OPS_OBJECT, &ctx->tcp_ops_load_errno);
	if (!ctx->tcp_ops_obj)
		return -ctx->tcp_ops_load_errno;

	return make_cgroup(ctx);
}

/* teardown closes the objects and removes the cgroup. */
static void teardown(struct sa_ctx *ctx) {
	bpf_object__close(ctx->tcp_ops_obj);
	bpf_object__close(ctx->missing_obj);
	bpf_object__close(ctx->map_obj);
	bpf_object__close(ctx->link_obj);
	if (ctx->cgroup_fd >= 0)
		close(ctx->cgroup_fd);
	if (ctx->cgroup[0])
		rmdir(ctx->cgroup);
}

/*
 * oracle_struct_ops_attach prints, for the struct_ops objects of the progs
 * directory dir, what bpf_link__update_map and bpf_map__attach_cgroup_opts
 * do: the map a link names after each update and refusal, the cgroup
 * attach refusals, the attach of a type that does not attach to cgroups,
 * and, where the kernel has bpf_tcp_ops, its cgroup links, updates,
 * placement and the connects their programs count. It needs root: it
 * loads, registers TCP congestion controls for a moment and makes a cgroup,
 * which it removes.
 */
int oracle_struct_ops_attach(const char *dir) {
	struct oracle_meta meta = {.case_name = "struct-ops-attach", .commit = true, .version = true};
	struct sa_ctx ctx       = {.cgroup_fd = -1};
	libbpf_print_fn_t old_print;
	struct json j;
	int err;

	old_print = libbpf_set_print(oracle_capture_warning);
	err       = setup(&ctx, dir);
	oracle_warning_reset();
	if (!err) {
		json_init(&j, stdout);
		json_obj_begin(&j, NULL);
		oracle_meta(&j, &meta);
		update_json(&j, &ctx);
		cgroup_json(&j, &ctx);
		tcp_ops_json(&j, &ctx);
		json_obj_end(&j);
		fputc('\n', stdout);
	}
	libbpf_set_print(old_print);
	teardown(&ctx);
	if (err)
		fprintf(stderr, "struct-ops-attach: %s\n", strerror(-err));
	return err != 0;
}
