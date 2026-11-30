// SPDX-License-Identifier: LGPL-2.1-only

// This constraint keeps the Go tool from treating the file as cgo
// source. clang reads it as a comment.

//go:build ignore

#include <linux/bpf.h>
#include <bpf_helpers.h>

// The kernel's TASK_COMM_LEN: a task name is at most 15 bytes and a NUL.
#define COMM_LEN 16

// comm_stats is the value stored for each process name: how many opens it
// made, and the times of its first and last open, in nanoseconds since
// boot. Three __u64, 24 bytes, with no padding.
struct comm_stats {
	__u64 count;
	__u64 first_ns;
	__u64 last_ns;
};

// stats maps a process name, NUL-padded to 16 bytes, to its comm_stats.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, char[COMM_LEN]);
	__type(value, struct comm_stats);
} stats SEC(".maps");

// The program reads nothing from the tracepoint's record, so ctx stays
// untyped: everything it needs comes from helpers.
SEC("tracepoint/syscalls/sys_enter_openat")
int handle_openat(void *ctx) {
	char comm[COMM_LEN] = {};
	struct comm_stats *s;
	__u64 now;

	// Helper 16 copies the calling task's name and NUL-terminates it.
	if (bpf_get_current_comm(comm, sizeof(comm)) < 0)
		return 0;
	// Helper 5 reads the monotonic clock: nanoseconds since boot, without
	// the time the system spent suspended.
	now = bpf_ktime_get_ns();

	s = bpf_map_lookup_elem(&stats, comm);
	if (!s) {
		// First open by this name: store a count of 1 and both times.
		struct comm_stats first = {
			.count = 1,
			.first_ns = now,
			.last_ns = now,
		};

		// BPF_NOEXIST fails if another CPU inserted the name in
		// between; then the second lookup finds that CPU's element.
		if (bpf_map_update_elem(&stats, comm, &first, BPF_NOEXIST) == 0)
			return 0;
		s = bpf_map_lookup_elem(&stats, comm);
		if (!s)
			return 0;
	}
	__atomic_fetch_add(&s->count, 1, __ATOMIC_RELAXED);
	// A plain store: another CPU may have stored a later time since this
	// one read the clock, so keep the later of the two.
	if (now > s->last_ns)
		s->last_ns = now;
	return 0;
}

// The helpers here are not GPL-only, but the examples keep one license.
char LICENSE[] SEC("license") = "GPL";
