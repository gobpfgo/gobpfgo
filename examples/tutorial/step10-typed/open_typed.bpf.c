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

// comm_stats is the value stored for each process name, as in
// step06-helpers: three __u64, 24 bytes, with no padding.
struct comm_stats {
	__u64 count;
	__u64 first_ns;
	__u64 last_ns;
};

// event is the record sent for each open of the Go process. The compiler
// puts 4 bytes of padding after dfd, so flags starts at a multiple of 8;
// the Go type spells that padding out.
struct event {
	__u64 boot_ns;           // offset 0: bpf_ktime_get_ns
	__u32 pid;               // offset 8
	__u32 uid;               // offset 12
	__s32 dfd;               // offset 16: AT_FDCWD is -100
	__u64 flags;             // offset 24, after 4 bytes of padding
	char comm[COMM_LEN];     // offset 32
	char filename[NAME_LEN]; // offset 48
};

_Static_assert(__builtin_offsetof(struct event, flags) == 24, "flags must be at offset 24");
_Static_assert(sizeof(struct event) == 80, "event must be 80 bytes");

// stats maps a process name, NUL-padded to 16 bytes, to its comm_stats,
// for every process on the system.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, char[COMM_LEN]);
	__type(value, struct comm_stats);
} stats SEC(".maps");

// opens counts the Go process's opens. A per-CPU array keeps one __u64
// per CPU in its single element, so each CPU adds to its own without an
// atomic operation.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} opens SEC(".maps");

// events carries one struct event per open of the Go process.
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

// target_tgid is set by Go before the load, so only the opens of the Go
// process are counted per CPU and sent as events.
const volatile __u32 target_tgid = 0;

// count_comm adds one open at now to the process name's comm_stats.
static __always_inline void count_comm(const char *comm, __u64 now) {
	struct comm_stats *s = bpf_map_lookup_elem(&stats, comm);

	if (!s) {
		struct comm_stats first = {
			.count    = 1,
			.first_ns = now,
			.last_ns  = now,
		};

		// BPF_NOEXIST fails if another CPU inserted the name in
		// between; then the second lookup finds that CPU's element.
		if (bpf_map_update_elem(&stats, comm, &first, BPF_NOEXIST) == 0)
			return;
		s = bpf_map_lookup_elem(&stats, comm);
		if (!s)
			return;
	}
	__atomic_fetch_add(&s->count, 1, __ATOMIC_RELAXED);
	if (now > s->last_ns)
		s->last_ns = now;
}

// send_event sends one record for the open to the ring buffer.
static __always_inline void send_event(struct openat_args *ctx, const char *comm, __u64 pid_tgid, __u64 now) {
	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);

	if (!e)
		return;

	// The reserved ring memory holds old bytes, padding included; zero
	// the whole record so nothing stale reaches user space.
	__builtin_memset(e, 0, sizeof(*e));
	e->boot_ns = now;
	e->pid     = pid_tgid >> 32;
	e->uid     = (__u32)bpf_get_current_uid_gid();
	e->dfd     = (__s32)ctx->dfd;
	e->flags   = ctx->flags;
	__builtin_memcpy(e->comm, comm, COMM_LEN);
	if (bpf_probe_read_user_str(e->filename, sizeof(e->filename), ctx->filename) < 0) {
		bpf_ringbuf_discard(e, 0);
		return;
	}
	bpf_ringbuf_submit(e, 0);
}

SEC("tracepoint/syscalls/sys_enter_openat")
int handle_openat(struct openat_args *ctx) {
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u64 now      = bpf_ktime_get_ns();
	char comm[COMM_LEN] = {};
	__u32 zero = 0;
	__u64 *count;

	if (bpf_get_current_comm(comm, sizeof(comm)) < 0)
		return 0;

	count_comm(comm, now);

	if ((pid_tgid >> 32) != target_tgid)
		return 0;

	count = bpf_map_lookup_elem(&opens, &zero);
	if (count)
		*count += 1;

	send_event(ctx, comm, pid_tgid, now);
	return 0;
}

// bpf_probe_read_user_str is a GPL-only helper.
char LICENSE[] SEC("license") = "GPL";
