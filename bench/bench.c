// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

/* bench times the libbpf operations that libbpf/bench_test.go times in the Go
 * port, with the same fixtures, map and program names, iteration counts and
 * warmup. Each operation runs warmup_iters() times untimed, then its
 * iteration count timed with CLOCK_MONOTONIC, and prints one line,
 * "<name> ns/op <mean>", on stdout; attach prints one more line for each half
 * of its iteration. A root-only operation that bpf() refuses with EPERM or
 * EACCES prints "<name> skip errno <n> (<text>)" instead. Details such as type
 * and byte counts go to stderr.
 */

#include "btf.h"
#include "libbpf.h"

#include <errno.h>
#include <limits.h>
#include <malloc.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define PROGS "../testdata/progs"
#define KPROBE_OBJECT PROGS "/kprobe.bpf.o"
#define LINK_A_OBJECT PROGS "/link_a.bpf.o"
#define LINK_B_OBJECT PROGS "/link_b.bpf.o"
#define VMLINUX_BTF "/sys/kernel/btf/vmlinux"

#define MAP_NAME "counts"
#define PROG_NAME "handle_open"
/* KPROBE_FUNC is the attach benchmark's target: a traceable kernel function
 * every kernel since 5.5 has on every architecture, which only
 * BPF_PROG_TEST_RUN of a tracing program calls, so the program never runs
 * while the benchmark attaches and detaches it.
 */
#define KPROBE_FUNC "bpf_fentry_test1"
#define DUMP_TYPE "task_struct"

#define OPEN_ITERS 2000
#define LOAD_ITERS 200
#define MAP_ITERS 200000
#define BTF_PARSE_ITERS 20
#define BTF_ACCESS_STRIDE 16
#define BTF_DEDUP_ITERS 3
#define LINKER_ITERS 200
#define ATTACH_ITERS 50
#define DUMP_ITERS 200

/* bench_fn runs one iteration. It returns 0 or a negative errno. */
typedef int (*bench_fn)(void *ctx);

static uint64_t now_ns(void) {
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

/* warmup_iters is the untimed iteration count before iters timed ones: a
 * tenth, at least one. libbpf/bench_test.go uses the same rule.
 */
static int warmup_iters(int iters) {
	return iters / 10 > 0 ? iters / 10 : 1;
}

static void print_result(const char *name, uint64_t elapsed, int iters) {
	printf("%s ns/op %.0f\n", name, (double)elapsed / iters);
	fflush(stdout);
}

/* finish reports err for name. A root-only operation refused with EPERM or
 * EACCES prints a skip line and succeeds; any other error fails.
 */
static int finish(const char *name, int err, bool root) {
	if (!err)
		return 0;
	if (root && (err == -EPERM || err == -EACCES)) {
		printf("%s skip errno %d (%s)\n", name, -err, strerror(-err));
		fflush(stdout);
		return 0;
	}
	fprintf(stderr, "%s: %s\n", name, strerror(-err));
	return 1;
}

/* run_bench runs fn warmup_iters(iters) times, then iters times timed, and
 * prints the mean. It returns 0 or the first error of fn.
 */
static int run_bench(const char *name, int iters, bench_fn fn, void *ctx) {
	uint64_t start;
	int i, err;

	for (i = 0; i < warmup_iters(iters); i++) {
		err = fn(ctx);
		if (err)
			return err;
	}

	start = now_ns();
	for (i = 0; i < iters; i++) {
		err = fn(ctx);
		if (err)
			return err;
	}
	print_result(name, now_ns() - start, iters);
	return 0;
}

static int neg_errno(void) {
	return errno ? -errno : -EINVAL;
}

/* open */

static int open_op(void *ctx) {
	struct bpf_object *obj;

	obj = bpf_object__open_file(ctx, NULL);
	if (!obj)
		return neg_errno();
	bpf_object__close(obj);
	return 0;
}

static int bench_open(const char *path) {
	return finish("open", run_bench("open", OPEN_ITERS, open_op, (void *)path), false);
}

/* load */

static int load_op(void *ctx) {
	struct bpf_object *obj;
	int err;

	obj = bpf_object__open_file(ctx, NULL);
	if (!obj)
		return neg_errno();
	err = bpf_object__load(obj);
	bpf_object__close(obj);
	return err;
}

static int bench_load(const char *path) {
	return finish("load", run_bench("load", LOAD_ITERS, load_op, (void *)path), true);
}

/* open_loaded opens and loads path into *objp. It returns 0 or a negative
 * errno.
 */
static int open_loaded(const char *path, struct bpf_object **objp) {
	struct bpf_object *obj;
	int err;

	obj = bpf_object__open_file(path, NULL);
	if (!obj)
		return neg_errno();
	err = bpf_object__load(obj);
	if (err) {
		bpf_object__close(obj);
		return err;
	}
	*objp = obj;
	return 0;
}

/* map */

struct map_ctx {
	struct bpf_map *map;
	__u32 key;
	__u64 value;
};

static int map_lookup_op(void *ctx) {
	struct map_ctx *m = ctx;

	return bpf_map__lookup_elem(m->map, &m->key, sizeof(m->key), &m->value, sizeof(m->value), 0);
}

static int map_update_op(void *ctx) {
	struct map_ctx *m = ctx;

	return bpf_map__update_elem(m->map, &m->key, sizeof(m->key), &m->value, sizeof(m->value), BPF_ANY);
}

static int bench_map(const char *path) {
	struct map_ctx m       = {.key = 0, .value = 1};
	struct bpf_object *obj = NULL;
	int err;

	err = open_loaded(path, &obj);
	if (err) {
		int ret = finish("map-lookup", err, true);
		return ret | finish("map-update", err, true);
	}

	m.map = bpf_object__find_map_by_name(obj, MAP_NAME);
	if (!m.map) {
		fprintf(stderr, "map %s not found in %s\n", MAP_NAME, path);
		bpf_object__close(obj);
		return 1;
	}

	err = finish("map-lookup", run_bench("map-lookup", MAP_ITERS, map_lookup_op, &m), true);
	if (!err) {
		m.value = 1;
		err     = finish("map-update", run_bench("map-update", MAP_ITERS, map_update_op, &m), true);
	}
	bpf_object__close(obj);
	return err;
}

/* btf */

static int btf_parse_op(void *ctx) {
	struct btf *btf;

	btf = btf__parse(ctx, NULL);
	if (!btf)
		return neg_errno();
	btf__free(btf);
	return 0;
}

/* btf_access_sum is what one btf_parse_access_op read: the bytes of the
 * names of the types it looked up, the sum of their sizes, and how many of
 * its two lookups by name found a type. libbpf/bench_test.go reports the same
 * values.
 */
struct btf_access_sum {
	__u64 names;
	__u64 sizes;
	int found;
};

struct btf_access_ctx {
	const char *path;
	struct btf_access_sum sum;
};

/* access_sized_kind reports whether btf_parse_access_op asks for the size of
 * a type of kind: the kinds that have a size, and the modifiers and arrays
 * that lead to one.
 */
static bool access_sized_kind(int kind) {
	switch (kind) {
	case BTF_KIND_INT:
	case BTF_KIND_PTR:
	case BTF_KIND_ARRAY:
	case BTF_KIND_STRUCT:
	case BTF_KIND_UNION:
	case BTF_KIND_ENUM:
	case BTF_KIND_ENUM64:
	case BTF_KIND_FLOAT:
	case BTF_KIND_TYPEDEF:
	case BTF_KIND_VOLATILE:
	case BTF_KIND_CONST:
	case BTF_KIND_RESTRICT:
	case BTF_KIND_TYPE_TAG:
		return true;
	}
	return false;
}

/* btf_access reads btf the way benchAccess in libbpf/bench_test.go does: the
 * type count, every BTF_ACCESS_STRIDE-th type from ID 1 with its name and,
 * for a kind that has a size, the size btf__resolve_size gives, and two
 * lookups by name and kind, DUMP_TYPE as a struct and KPROBE_FUNC as a
 * function.
 */
static struct btf_access_sum btf_access(const struct btf *btf) {
	struct btf_access_sum sum = {0};
	const struct btf_type *t;
	__u32 id, n;
	__s64 size;

	n = btf__type_cnt(btf);
	for (id = 1; id < n; id += BTF_ACCESS_STRIDE) {
		t = btf__type_by_id(btf, id);
		sum.names += strlen(btf__name_by_offset(btf, t->name_off));
		if (!access_sized_kind(btf_kind(t)))
			continue;
		size = btf__resolve_size(btf, id);
		if (size >= 0)
			sum.sizes += size;
	}
	sum.found += btf__find_by_name_kind(btf, DUMP_TYPE, BTF_KIND_STRUCT) > 0;
	sum.found += btf__find_by_name_kind(btf, KPROBE_FUNC, BTF_KIND_FUNC) > 0;
	return sum;
}

static int btf_parse_access_op(void *ctx) {
	struct btf_access_ctx *c = ctx;
	struct btf *btf;

	btf = btf__parse(c->path, NULL);
	if (!btf)
		return neg_errno();
	c->sum = btf_access(btf);
	btf__free(btf);
	return 0;
}

/* heap_in_use is the malloc heap in use: the arena bytes and the mmapped
 * chunks.
 */
static size_t heap_in_use(void) {
	struct mallinfo2 mi = mallinfo2();

	return mi.uordblks + mi.hblkhd;
}

/* print_live_heap parses path, with the btf_access reads when access is set,
 * and prints on stderr the malloc heap the table keeps in use, as the Go
 * benchmarks report live-B.
 */
static int print_live_heap(const char *name, const char *path, bool access) {
	size_t before = heap_in_use();
	struct btf *btf;

	btf = btf__parse(path, NULL);
	if (!btf)
		return neg_errno();
	if (access)
		btf_access(btf);
	fprintf(stderr, "%s %s live bytes %zu\n", name, path, heap_in_use() - before);
	btf__free(btf);
	return 0;
}

/* bench_btf_dedup parses path untimed in every iteration and times only
 * btf__dedup on the parsed table, the way the Go benchmark stops its timer
 * around BtfParse.
 */
static int bench_btf_dedup(const char *path) {
	int warmup       = warmup_iters(BTF_DEDUP_ITERS);
	uint64_t elapsed = 0, start;
	__u32 before = 0, after = 0;
	struct btf *btf;
	int i, err;

	for (i = -warmup; i < BTF_DEDUP_ITERS; i++) {
		btf = btf__parse(path, NULL);
		if (!btf)
			return neg_errno();
		before = btf__type_cnt(btf);
		start  = now_ns();
		err    = btf__dedup(btf, NULL);
		if (i >= 0)
			elapsed += now_ns() - start;
		after = btf__type_cnt(btf);
		btf__free(btf);
		if (err)
			return err;
	}
	fprintf(stderr, "btf-dedup %s types %u -> %u\n", path, before, after);
	print_result("btf-dedup", elapsed, BTF_DEDUP_ITERS);
	return 0;
}

/* bench_btf_parse_access times btf_parse_access_op and prints what it read
 * on stderr.
 */
static int bench_btf_parse_access(const char *path) {
	struct btf_access_ctx c = {.path = path};
	int err;

	err = run_bench("btf-parse-access", BTF_PARSE_ITERS, btf_parse_access_op, &c);
	if (err)
		return err;
	fprintf(stderr, "btf-parse-access %s name bytes %llu size sum %llu found %d\n", path, (unsigned long long)c.sum.names, (unsigned long long)c.sum.sizes, c.sum.found);
	return print_live_heap("btf-parse-access", path, true);
}

static int bench_btf(const char *path) {
	int err;

	err = finish("btf-parse", run_bench("btf-parse", BTF_PARSE_ITERS, btf_parse_op, (void *)path), false);
	if (!err)
		err = finish("btf-parse", print_live_heap("btf-parse", path, false), false);
	if (!err)
		err = finish("btf-parse-access", bench_btf_parse_access(path), false);
	if (err)
		return err;
	return finish("btf-dedup", bench_btf_dedup(path), false);
}

/* linker */

struct linker_ctx {
	const char *inputs[2];
	char output[PATH_MAX];
};

static int linker_op(void *ctx) {
	struct linker_ctx *c = ctx;
	struct bpf_linker *linker;
	int err = 0;
	int i;

	linker = bpf_linker__new(c->output, NULL);
	if (!linker)
		return neg_errno();
	for (i = 0; i < 2 && !err; i++)
		err = bpf_linker__add_file(linker, c->inputs[i], NULL);
	if (!err)
		err = bpf_linker__finalize(linker);
	bpf_linker__free(linker);
	if (unlink(c->output) && !err)
		err = neg_errno();
	return err;
}

static int bench_linker(const char *a, const char *b) {
	struct linker_ctx c = {.inputs = {a, b}};
	const char *tmp     = getenv("TMPDIR");
	char dir[PATH_MAX - 32]; /* leaves room for the output name */
	int err;

	snprintf(dir, sizeof(dir), "%s/gobpfgo-bench-XXXXXX", tmp && *tmp ? tmp : "/tmp");
	if (!mkdtemp(dir)) {
		fprintf(stderr, "mkdtemp %s: %s\n", dir, strerror(errno));
		return 1;
	}
	snprintf(c.output, sizeof(c.output), "%s/linked.bpf.o", dir);

	err = finish("linker", run_bench("linker", LINKER_ITERS, linker_op, &c), false);
	rmdir(dir);
	return err;
}

/* attach */

/* attach_ctx is the program to attach and the time the timed iterations
 * spent in each half: create_ns in bpf_program__attach_kprobe and destroy_ns
 * in bpf_link__destroy.
 */
struct attach_ctx {
	struct bpf_program *prog;
	uint64_t create_ns;
	uint64_t destroy_ns;
};

/* attach_op attaches the program to KPROBE_FUNC in the default mode, destroys
 * the link and adds the time of each half to the context.
 */
static int attach_op(struct attach_ctx *c) {
	uint64_t start, created;
	struct bpf_link *link;
	int err;

	start   = now_ns();
	link    = bpf_program__attach_kprobe(c->prog, false, KPROBE_FUNC);
	err     = link ? 0 : neg_errno();
	created = now_ns();

	if (err)
		return err;

	err = bpf_link__destroy(link);
	c->create_ns += created - start;
	c->destroy_ns += now_ns() - created;
	return err;
}

/* run_attach runs attach_op warmup_iters(ATTACH_ITERS) times untimed, which
 * also runs libbpf's one-time perf link probe, then ATTACH_ITERS times timed,
 * and prints the mean of the whole iteration as "attach" and of its halves as
 * "attach-create" and "attach-destroy".
 */
static int run_attach(struct attach_ctx *c) {
	uint64_t start;
	int i, err;

	for (i = 0; i < warmup_iters(ATTACH_ITERS); i++) {
		err = attach_op(c);
		if (err)
			return err;
	}

	c->create_ns  = 0;
	c->destroy_ns = 0;
	start         = now_ns();

	for (i = 0; i < ATTACH_ITERS; i++) {
		err = attach_op(c);
		if (err)
			return err;
	}

	print_result("attach", now_ns() - start, ATTACH_ITERS);
	print_result("attach-create", c->create_ns, ATTACH_ITERS);
	print_result("attach-destroy", c->destroy_ns, ATTACH_ITERS);
	return 0;
}

/* bench_attach opens and loads path and finds PROG_NAME, untimed, then runs
 * the attach benchmark on that program.
 */
static int bench_attach(const char *path) {
	struct attach_ctx c    = {0};
	struct bpf_object *obj = NULL;
	int err;

	err = open_loaded(path, &obj);
	if (err)
		return finish("attach", err, true);

	c.prog = bpf_object__find_program_by_name(obj, PROG_NAME);
	if (!c.prog) {
		fprintf(stderr, "program %s not found in %s\n", PROG_NAME, path);
		bpf_object__close(obj);
		return 1;
	}

	err = finish("attach", run_attach(&c), true);
	bpf_object__close(obj);
	return err;
}

/* dump */

/* dump_buf collects the dump text, as the Go benchmark appends it to a
 * reused byte slice.
 */
struct dump_buf {
	char *data;
	size_t len;
	size_t cap;
};

static void dump_printf(void *ctx, const char *fmt, va_list args) {
	struct dump_buf *b = ctx;
	va_list copy;
	size_t cap;
	char *data;
	int n;

	va_copy(copy, args);
	n = vsnprintf(b->data + b->len, b->cap - b->len, fmt, copy);
	va_end(copy);
	if (n < 0)
		return;
	if ((size_t)n >= b->cap - b->len) {
		cap = b->cap * 2;
		while (cap < b->len + (size_t)n + 1)
			cap *= 2;
		data = realloc(b->data, cap);
		if (!data)
			return;
		b->data = data;
		b->cap  = cap;
		vsnprintf(b->data + b->len, b->cap - b->len, fmt, args);
	}
	b->len += n;
}

struct dump_ctx {
	struct btf *btf;
	__u32 id; /* the type to dump, or 0 for every type */
	struct dump_buf buf;
};

static int dump_op(void *ctx) {
	struct dump_ctx *c = ctx;
	struct btf_dump *d;
	__u32 id, n;
	int err = 0;

	c->buf.len = 0;
	d          = btf_dump__new(c->btf, dump_printf, &c->buf, NULL);
	if (!d)
		return neg_errno();
	if (c->id) {
		err = btf_dump__dump_type(d, c->id);
	} else {
		n = btf__type_cnt(c->btf);
		for (id = 1; id < n && !err; id++)
			err = btf_dump__dump_type(d, id);
	}
	btf_dump__free(d);
	return err;
}

/* bench_dump dumps DUMP_TYPE and the types it depends on when path has it,
 * as vmlinux does, and every type otherwise.
 */
static int bench_dump(const char *path) {
	struct dump_ctx c = {0};
	int id, err;

	c.btf = btf__parse(path, NULL);
	if (!c.btf)
		return finish("btf-dump", neg_errno(), false);
	id   = btf__find_by_name_kind(c.btf, DUMP_TYPE, BTF_KIND_STRUCT);
	c.id = id > 0 ? (__u32)id : 0;

	c.buf.cap  = 4096;
	c.buf.data = malloc(c.buf.cap);
	if (!c.buf.data) {
		btf__free(c.btf);
		return finish("btf-dump", -ENOMEM, false);
	}

	err = finish("btf-dump", run_bench("btf-dump", DUMP_ITERS, dump_op, &c), false);
	if (!err)
		fprintf(stderr, "btf-dump %s type %s bytes %zu\n", path, c.id ? DUMP_TYPE : "all", c.buf.len);
	free(c.buf.data);
	btf__free(c.btf);
	return err;
}

/* btf_path is the BTF of the btf and dump subcommands: arg when given, then
 * GOBPFGO_BENCH_BTF, which libbpf/bench_test.go reads too, then vmlinux.
 */
static const char *btf_path(const char *arg) {
	const char *env = getenv("GOBPFGO_BENCH_BTF");

	if (arg)
		return arg;
	return env && *env ? env : VMLINUX_BTF;
}

static void usage(const char *prog) {
	fprintf(stderr, "usage: %s open [object]|load [object]|map [object]|btf [btf]|linker [object object]|attach [object]|dump [btf]|all\n", prog);
}

int main(int argc, char **argv) {
	const char *arg = argc > 2 ? argv[2] : NULL;
	int err         = 0;

	if (argc < 2) {
		usage(argv[0]);
		return 2;
	}

	if (strcmp(argv[1], "open") == 0 && argc <= 3)
		return bench_open(arg ? arg : KPROBE_OBJECT);
	if (strcmp(argv[1], "load") == 0 && argc <= 3)
		return bench_load(arg ? arg : KPROBE_OBJECT);
	if (strcmp(argv[1], "map") == 0 && argc <= 3)
		return bench_map(arg ? arg : KPROBE_OBJECT);
	if (strcmp(argv[1], "btf") == 0 && argc <= 3)
		return bench_btf(btf_path(arg));
	if (strcmp(argv[1], "linker") == 0 && argc == 2)
		return bench_linker(LINK_A_OBJECT, LINK_B_OBJECT);
	if (strcmp(argv[1], "linker") == 0 && argc == 4)
		return bench_linker(argv[2], argv[3]);
	if (strcmp(argv[1], "attach") == 0 && argc <= 3)
		return bench_attach(arg ? arg : KPROBE_OBJECT);
	if (strcmp(argv[1], "dump") == 0 && argc <= 3)
		return bench_dump(btf_path(arg));
	if (strcmp(argv[1], "all") == 0 && argc == 2) {
		err |= bench_open(KPROBE_OBJECT);
		err |= bench_load(KPROBE_OBJECT);
		err |= bench_map(KPROBE_OBJECT);
		err |= bench_btf(btf_path(NULL));
		err |= bench_linker(LINK_A_OBJECT, LINK_B_OBJECT);
		err |= bench_attach(KPROBE_OBJECT);
		err |= bench_dump(btf_path(NULL));
		return err;
	}

	usage(argv[0]);
	return 2;
}
