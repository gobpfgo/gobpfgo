// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include "oracle.h"

#include "bpf.h"
#include "libbpf.h"

#include <linux/bpf.h>

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

/* The offsets clang gave the fixture's globals: drain_flags and stop_after
 * in .data, drains, drain_ret and received_cnt in .bss.
 */
#define URB_DATA_SIZE 12
#define URB_DATA_FLAGS 0
#define URB_DATA_STOP_AFTER 8
#define URB_BSS_SIZE 20
#define URB_BSS_DRAINS 0
#define URB_BSS_DRAIN_RET 8
#define URB_BSS_RECEIVED_CNT 16

/* The fixture's struct record: size, drain and the first 64 bytes. */
#define URB_RECORD_HEAD 64
#define URB_RECORD_SIZE (8 + URB_RECORD_HEAD)

/* The descriptor number the closed-descriptor case duplicates to and
 * closes, above any the scenario holds.
 */
#define URB_CLOSED_FD 1000

#define URB_MAX_IDS 64

/*
 * struct urb_script is the producer the scenario drives and its own
 * read-only view of the ring, which shows the positions and the record
 * headers after each step.
 */
struct urb_script {
	struct json *j;
	struct user_ring_buffer *rb;
	struct bpf_map *data;
	struct bpf_map *bss;
	const volatile __u64 *cons_pos;
	const volatile __u64 *prod_pos;
	const uint8_t *ring;
	size_t page_size;
	__u32 ring_size;
	void *samples[URB_MAX_IDS];
	__u64 header_pos[URB_MAX_IDS];
	int next_id;
};

/* urb_pattern is byte i of the record with id, which the Go test writes
 * too.
 */
static uint8_t urb_pattern(int id, __u32 i) {
	return (uint8_t)(id * 0x25 + i * 0x0b + 1);
}

static int urb_map_view(struct urb_script *s, int map_fd) {
	void *view;

	view = mmap(NULL, s->page_size, PROT_READ, MAP_SHARED, map_fd, 0);
	if (view == MAP_FAILED)
		return 1;
	s->cons_pos = view;
	view        = mmap(NULL, s->page_size + 2 * (size_t)s->ring_size, PROT_READ, MAP_SHARED, map_fd, s->page_size);
	if (view == MAP_FAILED) {
		munmap((void *)s->cons_pos, s->page_size);
		return 1;
	}
	s->prod_pos = view;
	s->ring     = (const uint8_t *)view + s->page_size;
	return 0;
}

static void urb_unmap_view(struct urb_script *s) {
	munmap((void *)s->cons_pos, s->page_size);
	munmap((void *)s->prod_pos, s->page_size + 2 * (size_t)s->ring_size);
}

/* urb_positions prints the producer and consumer positions. */
static void urb_positions(struct urb_script *s) {
	json_u64(s->j, "prod", *s->prod_pos);
	json_u64(s->j, "cons", *s->cons_pos);
}

/* urb_header prints the 8-byte header of the record with id. */
static void urb_header(struct urb_script *s, int id) {
	json_hex(s->j, "header", s->ring + (s->header_pos[id] & (s->ring_size - 1)), BPF_RINGBUF_HDR_SZ);
}

static void urb_fill(int id, uint8_t *data, __u32 size) {
	for (__u32 i = 0; i < size; i++)
		data[i] = urb_pattern(id, i);
}

/*
 * urb_record prints the outcome of a reservation of size bytes for id and,
 * when it succeeded, fills the record and prints its header.
 */
static void urb_record(struct urb_script *s, int id, __u32 size, void *sample, int err) {
	json_s32(s->j, "errno", sample ? 0 : err);
	if (sample) {
		s->samples[id] = sample;
		urb_fill(id, sample, size);
	}
	urb_positions(s);
	if (sample)
		urb_header(s, id);
}

/* urb_reserve reserves size bytes and returns the record's id. */
static int urb_reserve(struct urb_script *s, __u32 size) {
	int id = s->next_id++;
	void *sample;
	int err;

	s->header_pos[id] = *s->prod_pos;
	sample            = user_ring_buffer__reserve(s->rb, size);
	err               = errno;
	json_obj_begin_compact(s->j, NULL);
	json_str(s->j, "op", "reserve");
	json_s32(s->j, "id", id);
	json_u32(s->j, "size", size);
	urb_record(s, id, size, sample, err);
	json_obj_end(s->j);
	return id;
}

static __u64 urb_now_ms(void) {
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (__u64)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/*
 * urb_reserve_blocking reserves size bytes waiting up to timeout_ms and
 * returns the record's id. For a positive timeout it prints whether the
 * call took at least that long.
 */
static int urb_reserve_blocking(struct urb_script *s, __u32 size, int timeout_ms) {
	int id = s->next_id++;
	__u64 start;
	void *sample;
	int err;

	s->header_pos[id] = *s->prod_pos;
	start             = urb_now_ms();
	sample            = user_ring_buffer__reserve_blocking(s->rb, size, timeout_ms);
	err               = errno;
	json_obj_begin_compact(s->j, NULL);
	json_str(s->j, "op", "reserve_blocking");
	json_s32(s->j, "id", id);
	json_u32(s->j, "size", size);
	json_s32(s->j, "timeout_ms", timeout_ms);
	if (timeout_ms > 0)
		json_bool(s->j, "waited", urb_now_ms() - start >= (__u64)timeout_ms);
	urb_record(s, id, size, sample, err);
	json_obj_end(s->j);
	return id;
}

/* urb_commit submits or discards the record with id. */
static void urb_commit(struct urb_script *s, int id, bool discard) {
	if (discard)
		user_ring_buffer__discard(s->rb, s->samples[id]);
	else
		user_ring_buffer__submit(s->rb, s->samples[id]);
	json_obj_begin_compact(s->j, NULL);
	json_str(s->j, "op", discard ? "discard" : "submit");
	json_s32(s->j, "id", id);
	urb_positions(s);
	urb_header(s, id);
	json_obj_end(s->j);
}

/*
 * urb_drain sets the drain flags and the callback's limit, calls getppid
 * once so the program drains the ring, and prints the drain's return value.
 */
static int urb_drain(struct urb_script *s, __u64 flags, __u32 stop_after) {
	uint8_t data[URB_DATA_SIZE] = {}, bss[URB_BSS_SIZE];
	__u32 zero                  = 0;
	__s64 ret;

	memcpy(data + URB_DATA_FLAGS, &flags, sizeof(flags));
	memcpy(data + URB_DATA_STOP_AFTER, &stop_after, sizeof(stop_after));
	if (bpf_map__update_elem(s->data, &zero, sizeof(zero), data, sizeof(data), BPF_ANY))
		return 1;
	getppid();
	if (bpf_map__lookup_elem(s->bss, &zero, sizeof(zero), bss, sizeof(bss), 0))
		return 1;
	memcpy(&ret, bss + URB_BSS_DRAIN_RET, sizeof(ret));

	json_obj_begin_compact(s->j, NULL);
	json_str(s->j, "op", "drain");
	json_u64(s->j, "flags", flags);
	json_u32(s->j, "stop_after", stop_after);
	json_s64(s->j, "ret", ret);
	urb_positions(s);
	json_obj_end(s->j);
	return 0;
}

/*
 * urb_refusals tries the sizes and timeouts libbpf refuses before it looks
 * at the free space: the busy and discard bits, a record larger than the
 * ring, a negative timeout other than -1 and a blocking record larger than
 * the ring.
 */
static void urb_refusals(struct urb_script *s) {
	urb_reserve(s, BPF_RINGBUF_BUSY_BIT | 8);
	urb_reserve(s, BPF_RINGBUF_DISCARD_BIT | 8);
	urb_reserve(s, s->ring_size - 7);
	urb_reserve_blocking(s, 8, -2);
	urb_reserve_blocking(s, s->ring_size, 0);
}

/*
 * urb_records sends five records, the fourth discarded, then three the
 * callback stops after two of, then a busy record with a submitted one
 * behind it, which the drain does not pass until the busy one is
 * submitted.
 */
static int urb_records(struct urb_script *s) {
	int ids[5], busy, behind;
	__u32 sizes[] = {1, 13, 0, 24, 64};

	for (int i = 0; i < 5; i++)
		ids[i] = urb_reserve(s, sizes[i]);
	for (int i = 0; i < 5; i++)
		urb_commit(s, ids[i], i == 3);
	if (urb_drain(s, 0, 0))
		return 1;

	for (__u32 size = 8; size <= 24; size += 8)
		urb_commit(s, urb_reserve(s, size), false);
	if (urb_drain(s, 0, 2) || urb_drain(s, 0, 0))
		return 1;

	busy   = urb_reserve(s, 32);
	behind = urb_reserve(s, 8);
	urb_commit(s, behind, false);
	if (urb_drain(s, 0, 0))
		return 1;
	urb_commit(s, busy, false);
	return urb_drain(s, 0, 0);
}

/*
 * urb_full fills the whole ring with one record, so the next reservation,
 * blocking or not, finds no space, then lets the program drain it.
 */
static int urb_full(struct urb_script *s) {
	int id = urb_reserve(s, s->ring_size - BPF_RINGBUF_HDR_SZ);

	urb_reserve(s, 0);
	urb_reserve_blocking(s, 0, 0);
	urb_commit(s, id, false);
	return urb_drain(s, 0, 0);
}

/*
 * urb_fill_to sends and drains one record that moves the producer
 * position to pos modulo the ring size, when it is not there already.
 */
static int urb_fill_to(struct urb_script *s, __u32 pos) {
	__u32 gap = (pos - (__u32)*s->prod_pos) & (s->ring_size - 1);

	if (gap == 0)
		return 0;
	urb_commit(s, urb_reserve(s, gap - BPF_RINGBUF_HDR_SZ), false);
	return urb_drain(s, 0, 0);
}

/*
 * urb_wrap sends a record whose header sits 16 bytes before the end of the
 * ring, so its data runs past the end, and one whose header ends the ring,
 * so its data starts at the beginning.
 */
static int urb_wrap(struct urb_script *s) {
	if (urb_fill_to(s, s->ring_size - 16))
		return 1;
	urb_commit(s, urb_reserve(s, 40), false);
	if (urb_drain(s, 0, 0) || urb_fill_to(s, s->ring_size - BPF_RINGBUF_HDR_SZ))
		return 1;
	urb_commit(s, urb_reserve(s, 24), false);
	return urb_drain(s, 0, 0);
}

/*
 * urb_blocking fills the ring with two halves and drains only the first,
 * so the ring has free space but not enough for a record larger than half.
 * A blocking reservation of that record without a time limit returns after
 * one wakeup, which the free space gives at once, and one with a time limit
 * keeps retrying until the time is up; a record of half the ring then fits.
 */
static int urb_blocking(struct urb_script *s) {
	__u32 half = s->ring_size / 2 - BPF_RINGBUF_HDR_SZ;

	urb_commit(s, urb_reserve(s, half), false);
	urb_commit(s, urb_reserve(s, half), false);
	if (urb_drain(s, 0, 1))
		return 1;
	urb_reserve_blocking(s, half + 1, -1);
	urb_reserve_blocking(s, half + 1, 50);
	urb_commit(s, urb_reserve_blocking(s, half, -1), false);
	return urb_drain(s, 0, 0);
}

static int urb_steps(struct urb_script *s) {
	int err;

	json_arr_begin(s->j, "steps");
	urb_refusals(s);
	err = urb_records(s) || urb_full(s) || urb_wrap(s) || urb_blocking(s);
	json_arr_end(s->j);
	return err;
}

/*
 * urb_received prints how many drains ran and every record the program
 * received: its size, the drain that delivered it and its first bytes.
 */
static int urb_received(struct json *j, struct bpf_object *obj, struct bpf_map *bss) {
	struct bpf_map *received = bpf_object__find_map_by_name(obj, "received");
	uint8_t value[URB_BSS_SIZE], rec[URB_RECORD_SIZE];
	__u32 zero = 0, cnt, drains, size, drain;

	if (!received || bpf_map__lookup_elem(bss, &zero, sizeof(zero), value, sizeof(value), 0))
		return 1;
	memcpy(&drains, value + URB_BSS_DRAINS, sizeof(drains));
	memcpy(&cnt, value + URB_BSS_RECEIVED_CNT, sizeof(cnt));

	json_u32(j, "drains", drains);
	json_arr_begin(j, "received");
	for (__u32 i = 0; i < cnt; i++) {
		if (bpf_map__lookup_elem(received, &i, sizeof(i), rec, sizeof(rec), 0))
			return 1;
		memcpy(&size, rec, sizeof(size));
		memcpy(&drain, rec + 4, sizeof(drain));
		json_obj_begin_compact(j, NULL);
		json_u32(j, "size", size);
		json_u32(j, "drain", drain);
		json_hex(j, "head", rec + 8, size < URB_RECORD_HEAD ? size : URB_RECORD_HEAD);
		json_obj_end(j);
	}
	json_arr_end(j);
	return 0;
}

/* urb_new_case prints the errno and warning of user_ring_buffer__new(fd). */
static void urb_new_case(struct json *j, const char *name, int fd) {
	struct user_ring_buffer *rb;
	int err;

	oracle_warning_reset();
	rb  = user_ring_buffer__new(fd, NULL);
	err = rb ? 0 : errno;
	json_obj_begin_compact(j, NULL);
	json_str(j, "case", name);
	json_s32(j, "errno", err);
	json_str(j, "warning", oracle_first_warning());
	json_obj_end(j);
	user_ring_buffer__free(rb);
}

/*
 * urb_new_cases prints libbpf's refusals of a closed descriptor, a kernel
 * ring buffer and an array, with the warning each prints.
 */
static int urb_new_cases(struct json *j, struct bpf_object *obj, int map_fd) {
	struct bpf_map *kernel_rb = bpf_object__find_map_by_name(obj, "kernel_rb");
	struct bpf_map *received  = bpf_object__find_map_by_name(obj, "received");
	int closed                = fcntl(map_fd, F_DUPFD_CLOEXEC, URB_CLOSED_FD);
	libbpf_print_fn_t old_print;

	if (!kernel_rb || !received || closed < 0)
		return 1;
	close(closed);

	old_print = libbpf_set_print(oracle_capture_warning);
	json_arr_begin(j, "new");
	urb_new_case(j, "closed", closed);
	urb_new_case(j, "ringbuf", bpf_map__fd(kernel_rb));
	urb_new_case(j, "array", bpf_map__fd(received));
	json_arr_end(j);
	libbpf_set_print(old_print);
	return 0;
}

static struct bpf_object *urb_load(const char *path) {
	__u32 tgid = getpid();
	struct bpf_object *obj;
	struct bpf_map *rodata;

	obj = bpf_object__open_file(path, NULL);
	if (libbpf_get_error(obj))
		return NULL;
	rodata = bpf_object__find_map_by_name(obj, ".rodata");
	if (!rodata || bpf_map__set_initial_value(rodata, &tgid, sizeof(tgid)) || bpf_object__load(obj)) {
		bpf_object__close(obj);
		return NULL;
	}
	return obj;
}

/*
 * urb_run makes the user ring buffer for map, maps the scenario's view of
 * it and runs the steps.
 */
static int urb_run(struct json *j, struct bpf_object *obj, struct bpf_map *map) {
	struct urb_script s = {.j = j, .page_size = sysconf(_SC_PAGE_SIZE), .ring_size = bpf_map__max_entries(map)};
	int err;

	s.data = bpf_object__find_map_by_name(obj, ".data");
	s.bss  = bpf_object__find_map_by_name(obj, ".bss");
	if (!s.data || !s.bss || bpf_map__value_size(s.data) != URB_DATA_SIZE || bpf_map__value_size(s.bss) != URB_BSS_SIZE)
		return 1;

	s.rb = user_ring_buffer__new(bpf_map__fd(map), NULL);
	if (!s.rb)
		return 1;
	if (urb_map_view(&s, bpf_map__fd(map))) {
		user_ring_buffer__free(s.rb);
		return 1;
	}
	json_u32(j, "ring_size", s.ring_size);
	err = urb_steps(&s);
	urb_unmap_view(&s);
	user_ring_buffer__free(s.rb);
	return err;
}

/*
 * oracle_user_ringbuf loads user_ringbuf.bpf.o, attaches drain_records to
 * the getppid tracepoint and drives libbpf's user ring buffer producer
 * against it: the refusals of user_ring_buffer__new, the reservation
 * refusals, records submitted and discarded, a drain the callback stops, a
 * busy record, a full ring, records that wrap around the end of the ring
 * and the blocking reservation's wakeup and timeout. It prints each step
 * and what the program received. It needs root and a kernel with user ring
 * buffers and the bpf_dynptr_size kfunc, Linux 6.4 or newer.
 */
int oracle_user_ringbuf(const char *path) {
	struct oracle_meta meta = {.case_name = "user-ringbuf", .commit = true, .version = true};
	struct bpf_program *prog;
	struct bpf_object *obj;
	struct bpf_link *link;
	struct bpf_map *map;
	struct json j;
	int err;

	obj = urb_load(path);
	if (!obj) {
		fprintf(stderr, "load %s: %s\n", path, strerror(errno));
		return 1;
	}
	prog = bpf_object__find_program_by_name(obj, "drain_records");
	map  = bpf_object__find_map_by_name(obj, "user_rb");
	link = prog ? bpf_program__attach(prog) : NULL;
	if (!map || !link) {
		fprintf(stderr, "attach drain_records: %s\n", strerror(errno));
		bpf_object__close(obj);
		return 1;
	}

	json_init(&j, stdout);
	json_obj_begin(&j, NULL);
	oracle_meta(&j, &meta);
	json_str(&j, "object", oracle_basename(path));
	err = urb_new_cases(&j, obj, bpf_map__fd(map)) || urb_run(&j, obj, map) || urb_received(&j, obj, bpf_object__find_map_by_name(obj, ".bss"));
	json_obj_end(&j);
	fputc('\n', stdout);

	bpf_link__destroy(link);
	bpf_object__close(obj);
	if (err)
		fprintf(stderr, "user ringbuf scenario failed\n");
	return err;
}
