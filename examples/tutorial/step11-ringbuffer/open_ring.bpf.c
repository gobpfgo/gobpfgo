// SPDX-License-Identifier: LGPL-2.1-only

// The minimal ring buffer program of the manual: one record per openat(2)
// call, carrying the process ID and the file name.

// This constraint keeps the Go tool from treating the file as cgo
// source. clang reads it as a comment.

//go:build ignore

#include <linux/bpf.h>
#include <bpf_helpers.h>

#define NAME_LEN 32

// openat_args mirrors the record of the syscalls/sys_enter_openat
// tracepoint: the 8-byte common header, the system call number, then one
// 8-byte slot per system call argument. Only filename is read here.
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

// event is the record the program sends to Go. Every field sits at a
// multiple of its size, so the struct has no padding: 36 bytes that Go
// decodes at fixed offsets.
struct event {
	__u32 pid;               // offset 0: the process ID, the TGID
	char filename[NAME_LEN]; // offset 4, NUL-terminated
};

_Static_assert(sizeof(struct event) == 36, "event must be 36 bytes");

// events is a ring buffer: one buffer of max_entries bytes shared by all
// CPUs. The size is a power of 2 and a multiple of the page size.
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 64 * 1024);
} events SEC(".maps");

SEC("tracepoint/syscalls/sys_enter_openat")
int ring_openat(struct openat_args *ctx) {
	struct event *e;

	// Reserve room for one record. NULL means the ring has no room: the
	// reader is behind, and this event is dropped.
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return 0;

	e->pid = bpf_get_current_pid_tgid() >> 32;
	// The reserved ring memory holds old bytes; clear the name first so
	// nothing past the copied string reaches user space.
	__builtin_memset(e->filename, 0, sizeof(e->filename));
	if (bpf_probe_read_user_str(e->filename, sizeof(e->filename), ctx->filename) < 0) {
		// A reservation must end in a submit or a discard.
		bpf_ringbuf_discard(e, 0);
		return 0;
	}

	// Submit makes the record visible to the reader.
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// bpf_probe_read_user_str is a GPL-only helper.
char LICENSE[] SEC("license") = "GPL";
