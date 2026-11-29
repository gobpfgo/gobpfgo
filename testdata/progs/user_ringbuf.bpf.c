// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>

/* drain_records drains user_rb once for every getppid of the test's process
 * and copies each record it receives into received, in order: the record's
 * size, which drain delivered it and its first RECORD_HEAD bytes. The test
 * sets drain_flags and stop_after in .data before a drain; the callback
 * stops the drain once stop_after records came in. kernel_rb and received
 * are maps of the wrong type for a user ring buffer. The record's size
 * comes from the bpf_dynptr_size kfunc, so the program needs Linux 6.4,
 * while user ring buffers came in 6.1: the verifier of 7.x walks a search
 * for the size inside the drain's callback once per size and gives up.
 */

#define RING_SIZE (64 * 1024)
#define RECORD_HEAD 64
#define RECORD_SLOTS 64

struct {
	__uint(type, BPF_MAP_TYPE_USER_RINGBUF);
	__uint(max_entries, RING_SIZE);
} user_rb SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, RING_SIZE);
} kernel_rb SEC(".maps");

struct record {
	__u32 size;
	__u32 drain;
	__u8 head[RECORD_HEAD];
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, RECORD_SLOTS);
	__type(key, __u32);
	__type(value, struct record);
} received SEC(".maps");

/* target_tgid limits the program to the test's process. */
const volatile __u32 target_tgid;

/* The flags of the next drain and how many records it accepts, 0 for all. */
__u64 drain_flags SEC(".data") = 0;
__u32 stop_after SEC(".data")  = 0;

/* How many drains ran, how many records came in, how many the current
 * drain accepted and the last drain's return value.
 */
__u32 drains;
__u32 received_cnt;
__u32 drain_seen;
__s64 drain_ret;

/* bpf_dynptr_size returns __u32 up to Linux 6.x and u64 later; libbpf
 * takes either for this declaration, as integers of any size are
 * compatible.
 */
extern __u32 bpf_dynptr_size(const struct bpf_dynptr *p) __ksym;

static long record_sample(const struct bpf_dynptr *dynptr, void *ctx) {
	__u32 size = bpf_dynptr_size(dynptr);
	__u32 slot = received_cnt;
	struct record *rec;

	rec = bpf_map_lookup_elem(&received, &slot);
	if (!rec)
		return 1;

	rec->size  = size;
	rec->drain = drains;
	bpf_dynptr_read(rec->head, size < RECORD_HEAD ? size : RECORD_HEAD, dynptr, 0, 0);
	received_cnt++;
	drain_seen++;
	return stop_after && drain_seen >= stop_after;
}

SEC("tp/syscalls/sys_enter_getppid")
int drain_records(void *ctx) {
	if ((bpf_get_current_pid_tgid() >> 32) != target_tgid)
		return 0;

	drains++;
	drain_seen = 0;
	drain_ret  = bpf_user_ringbuf_drain(&user_rb, record_sample, NULL, drain_flags);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
