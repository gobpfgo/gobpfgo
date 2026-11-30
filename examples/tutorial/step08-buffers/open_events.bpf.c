// SPDX-License-Identifier: LGPL-2.1-only

// This constraint keeps the Go tool from treating the file as cgo
// source. clang reads it as a comment.

//go:build ignore

#include <linux/bpf.h>
#include <bpf_helpers.h>

#define COMM_LEN 16
#define NAME_LEN 32

// openat_args mirrors the record of the syscalls/sys_enter_openat
// tracepoint, as in step02-tracepoint: the 8-byte common header, the
// system call number, then one 8-byte slot per system call argument.
struct openat_args {
	unsigned short common_type;
	unsigned char common_flags;
	unsigned char common_preempt_count;
	int common_pid;
	int syscall_nr;
	long dfd;
	const char *filename; // offset 24, a user-space pointer
	long flags;
	long mode;
};

_Static_assert(__builtin_offsetof(struct openat_args, filename) == 24,
	       "filename must be at offset 24, as in the format file");

// event is the record both programs send to user space. Every field sits
// at a multiple of its size, so the struct has no padding: 72 bytes that
// Go decodes field by field.
struct event {
	__u64 ts_ns;             // offset 0: bpf_ktime_get_ns
	__u32 pid;               // offset 8: the process ID, the TGID
	__u32 tid;               // offset 12: the thread ID
	__u32 uid;               // offset 16
	__u32 gid;               // offset 20
	char comm[COMM_LEN];     // offset 24
	char filename[NAME_LEN]; // offset 40
};

_Static_assert(sizeof(struct event) == 72, "event must be 72 bytes");

// events is a ring buffer: one buffer of max_entries bytes shared by all
// CPUs. The size is a power of 2 and a multiple of the page size.
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

// perf_events is a perf event array: one slot per CPU, which the Go
// reader fills with a perf event and its ring. With max_entries left out,
// the loader sizes it to the number of possible CPUs.
struct {
	__uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(__u32));
} perf_events SEC(".maps");

// target_tgid is set by Go before the load, so both programs send only
// the opens of the Go process.
const volatile __u32 target_tgid = 0;

// fill_event fills e for the current task and returns 0, or a negative
// error when the file name cannot be read.
static __always_inline int fill_event(struct event *e, struct openat_args *ctx, __u64 pid_tgid) {
	__u64 uid_gid = bpf_get_current_uid_gid();

	// The reserved ring memory holds old bytes; zero the whole record so
	// nothing past the copied strings reaches user space.
	__builtin_memset(e, 0, sizeof(*e));
	e->ts_ns = bpf_ktime_get_ns();
	e->pid = pid_tgid >> 32;
	e->tid = (__u32)pid_tgid;
	e->uid = (__u32)uid_gid;
	e->gid = uid_gid >> 32;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	if (bpf_probe_read_user_str(e->filename, sizeof(e->filename), ctx->filename) < 0)
		return -1;
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_openat")
int ring_openat(struct openat_args *ctx) {
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	struct event *e;

	if ((pid_tgid >> 32) != target_tgid)
		return 0;

	// Reserve a record in the ring. NULL means the ring has no room:
	// the reader is behind, and this event is dropped.
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return 0;
	if (fill_event(e, ctx, pid_tgid) < 0) {
		// A reservation must end in a submit or a discard.
		bpf_ringbuf_discard(e, 0);
		return 0;
	}
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_openat")
int perf_openat(struct openat_args *ctx) {
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	struct event rec;

	if ((pid_tgid >> 32) != target_tgid)
		return 0;

	// The record is built on the stack, then copied into the ring of the
	// CPU this program runs on.
	if (fill_event(&rec, ctx, pid_tgid) < 0)
		return 0;
	bpf_perf_event_output(ctx, &perf_events, BPF_F_CURRENT_CPU, &rec, sizeof(rec));
	return 0;
}

// bpf_probe_read_user_str is a GPL-only helper.
char LICENSE[] SEC("license") = "GPL";
