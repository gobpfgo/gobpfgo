// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include "oracle.h"

#include "bpf.h"
#include "libbpf.h"

#include <linux/bpf.h>

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define PROG_DIR_MAX PATH_MAX
#define BPF_COOKIE 0x1234
#define COOKIE_MAP "cookies"
#define COUNTS_MAP "counts"
#define LOOP_TARGET "usdt_loop_target"
#define LOOP_TARGET_SPEC LOOP_TARGET ":loop_site_?"

/*
 * The datagram the tcx and netfilter programs count: tcx.bpf.o matches its
 * UDP destination port and netfilter.bpf.o the IPv4 length of its payload
 * with the 20-byte IPv4 and 8-byte UDP headers.
 */
#define NET_TARGET_PORT 4242
#define NET_PAYLOAD_LEN 77

/*
 * The tracing multi programs of the host architecture in tracing_multi.bpf.o
 * and the pattern their sections name, the getresuid and getresgid system
 * call handlers.
 */
#if defined(__x86_64__)
#define MULTI_PROG(kind) kind "_multi_x64"
#define MULTI_TARGETS "__x64_sys_getres?id"
#else
#define MULTI_PROG(kind) kind "_multi_arm64"
#define MULTI_TARGETS "__arm64_sys_getres?id"
#endif

/* The IPv4 netfilter hook of the netfilter cases. */
#define NF_PROTO_IPV4 2
#define NF_HOOK_LOCAL_OUT 3
#define NF_PRIORITY -128

/*
 * A netfilter case attaches to this hook. A pf of 0 passes NULL options,
 * which libbpf reads as all zeros.
 */
struct netfilter_hook {
	__u32 pf;
	__u32 hooknum;
	__s32 priority;
};

/*
 * A case attaches program in object as kind to target. mode is the
 * bpf_kprobe_opts or bpf_uprobe_opts attach mode of a kprobe or uprobe case
 * and PROBE_ATTACH_MODE_DEFAULT for the other kinds. A cookie case passes
 * BPF_COOKIE and reads it back from the cookies map; its kprobe, uprobe and
 * ksyscall cases retype cookie.bpf.o's tracepoint program as a kprobe
 * program. An auto_attach case attaches through bpf_program__attach and the
 * program's section name, of which target is a copy. unique_match sets the
 * kprobe multi option of that name. A fails case expects libbpf to refuse the
 * attach and records the errno. A tcx or netkit case attaches to the
 * interface its target names, or to ifindex 0 when the target is empty, with
 * NULL options; a netfilter case to its netfilter hook. A tracing multi case
 * attaches to the pattern its target names with NULL options.
 */
struct attach_case {
	const char *kind;
	const char *object;
	const char *program;
	const char *category;
	const char *target;
	enum probe_attach_mode mode;
	bool retprobe;
	bool cookie;
	bool auto_attach;
	bool unique_match;
	bool fails;
	struct netfilter_hook netfilter;
};

static const struct attach_case attach_cases[] = {
	{.kind = "kprobe", .object = "kprobe.bpf.o", .program = "handle_open", .target = "do_sys_openat2"},
	{.kind = "kretprobe", .object = "kprobe.bpf.o", .program = "handle_open", .target = "do_sys_openat2", .retprobe = true},
	{.kind = "tracepoint", .object = "tracepoint.bpf.o", .program = "handle_tracepoint", .category = "syscalls", .target = "sys_enter_openat"},
	{.kind = "uprobe", .object = "uprobe.bpf.o", .program = "handle_uprobe", .target = "oracle_uprobe_target"},
	{.kind = "uretprobe", .object = "uprobe.bpf.o", .program = "handle_uretprobe", .target = "oracle_uprobe_target", .retprobe = true},
	{.kind = "fentry", .object = "fentry.bpf.o", .program = "handle_fentry", .target = "do_sys_openat2"},
	{.kind = "fexit", .object = "fentry.bpf.o", .program = "handle_fexit", .target = "do_sys_openat2"},
	{.kind = "raw_tracepoint", .object = "raw_tp.bpf.o", .program = "handle_raw_tp", .target = "sys_enter"},
	{.kind = "kprobe_multi", .object = "kprobe_multi.bpf.o", .program = "handle_open_multi", .target = "do_sys_openat2"},
	{.kind = "kretprobe_multi", .object = "kprobe_multi.bpf.o", .program = "handle_open_multi", .target = "do_sys_openat2", .retprobe = true},
	{.kind = "lsm", .object = "lsm.bpf.o", .program = "handle_lsm", .target = "file_open"},
	{.kind = "cookie", .object = "cookie.bpf.o", .program = "handle_cookie", .category = "syscalls", .target = "sys_enter_openat", .cookie = true},
	{.kind = "kprobe", .object = "kprobe.bpf.o", .program = "handle_open", .target = "do_sys_openat2", .mode = PROBE_ATTACH_MODE_LEGACY},
	{.kind = "kprobe", .object = "kprobe.bpf.o", .program = "handle_open", .target = "do_sys_openat2", .mode = PROBE_ATTACH_MODE_PERF},
	{.kind = "kprobe", .object = "kprobe.bpf.o", .program = "handle_open", .target = "do_sys_openat2", .mode = PROBE_ATTACH_MODE_LINK},
	{.kind = "kprobe", .object = "cookie.bpf.o", .program = "handle_cookie", .target = "do_sys_openat2", .mode = PROBE_ATTACH_MODE_LINK, .cookie = true},
	{.kind = "uprobe", .object = "uprobe.bpf.o", .program = "handle_uprobe", .target = "oracle_uprobe_target", .mode = PROBE_ATTACH_MODE_LEGACY},
	{.kind = "uprobe", .object = "uprobe.bpf.o", .program = "handle_uprobe", .target = "oracle_uprobe_target", .mode = PROBE_ATTACH_MODE_PERF},
	{.kind = "uprobe", .object = "uprobe.bpf.o", .program = "handle_uprobe", .target = "oracle_uprobe_target", .mode = PROBE_ATTACH_MODE_LINK},
	{.kind = "ksyscall", .object = "ksyscall.bpf.o", .program = "handle_ksyscall", .target = "getpid"},
	{.kind = "kretsyscall", .object = "ksyscall.bpf.o", .program = "handle_kretsyscall", .target = "getpid", .retprobe = true},
	{.kind = "ksyscall", .object = "cookie.bpf.o", .program = "handle_cookie", .target = "getpid", .cookie = true},
	{.kind = "ksyscall", .object = "ksyscall.bpf.o", .program = "handle_ksyscall", .target = "getpid", .auto_attach = true},
	{.kind = "kretsyscall", .object = "ksyscall.bpf.o", .program = "handle_kretsyscall", .target = "getpid", .retprobe = true, .auto_attach = true},
	{.kind = "ksyscall", .object = "ksyscall.bpf.o", .program = "handle_ksyscall_bare", .target = "", .auto_attach = true, .fails = true},
	{.kind = "ksyscall", .object = "ksyscall.bpf.o", .program = "handle_ksyscall", .target = "gobpfgo_no_such_syscall", .fails = true},
	{.kind = "kprobe_multi", .object = "kprobe_multi.bpf.o", .program = "handle_open_multi", .target = "do_sys_openat2", .unique_match = true},
	{.kind = "kprobe_multi", .object = "kprobe_multi.bpf.o", .program = "handle_open_multi", .target = "do_sys_open*", .unique_match = true, .fails = true},
	{.kind = "uprobe_multi", .object = "uprobe_multi.bpf.o", .program = "handle_multi", .target = LOOP_TARGET_SPEC, .auto_attach = true},
	{.kind = "uretprobe_multi", .object = "uprobe_multi.bpf.o", .program = "handle_multi_return", .target = LOOP_TARGET_SPEC, .retprobe = true, .auto_attach = true},
	{.kind = "uprobe_multi", .object = "uprobe_multi.bpf.o", .program = "handle_multi_sleepable", .target = LOOP_TARGET_SPEC, .auto_attach = true},
	{.kind = "uprobe_multi", .object = "uprobe_multi.bpf.o", .program = "handle_multi_bare", .target = "", .auto_attach = true, .fails = true},
	{.kind = "uprobe_multi", .object = "uprobe_multi.bpf.o", .program = "handle_multi_no_pattern", .target = LOOP_TARGET, .auto_attach = true, .fails = true},
	{.kind = "uprobe_session", .object = "uprobe_session.bpf.o", .program = "handle_session", .target = LOOP_TARGET_SPEC, .auto_attach = true},
	{.kind = "iter", .object = "iter.bpf.o", .program = "dump_bpf_map", .target = "bpf_map"},
	{.kind = "tcx", .object = "tcx.bpf.o", .program = "tcx_ingress", .target = "lo"},
	{.kind = "tcx", .object = "tcx.bpf.o", .program = "tcx_egress", .target = "lo"},
	{.kind = "tcx", .object = "tcx.bpf.o", .program = "tcx_ingress", .target = "", .fails = true},
	{.kind = "tcx", .object = "netkit.bpf.o", .program = "netkit_primary", .target = "lo", .fails = true},
	{.kind = "tcx", .object = "netfilter.bpf.o", .program = "nf_local_out", .target = "lo", .fails = true},
	{.kind = "netkit", .object = "tcx.bpf.o", .program = "tcx_ingress", .target = "lo"},
	{.kind = "netkit", .object = "netkit.bpf.o", .program = "netkit_primary", .target = "lo", .fails = true},
	{.kind = "netfilter", .object = "netfilter.bpf.o", .program = "nf_local_out", .target = "", .netfilter = {NF_PROTO_IPV4, NF_HOOK_LOCAL_OUT, NF_PRIORITY}},
	{.kind = "netfilter", .object = "netfilter.bpf.o", .program = "nf_local_out", .target = "", .fails = true},
	{.kind = "netfilter", .object = "tcx.bpf.o", .program = "tcx_ingress", .target = "", .netfilter = {NF_PROTO_IPV4, NF_HOOK_LOCAL_OUT, NF_PRIORITY}, .fails = true},
	{.kind = "tcx", .object = "tcx.bpf.o", .program = "tcx_egress", .target = "", .auto_attach = true, .fails = true},
	{.kind = "netkit", .object = "netkit.bpf.o", .program = "netkit_peer", .target = "", .auto_attach = true, .fails = true},
	{.kind = "netfilter", .object = "netfilter.bpf.o", .program = "nf_local_out", .target = "", .auto_attach = true, .fails = true},
	{.kind = "fentry_multi", .object = "tracing_multi.bpf.o", .program = MULTI_PROG("fentry"), .target = MULTI_TARGETS, .auto_attach = true},
	{.kind = "fexit_multi", .object = "tracing_multi.bpf.o", .program = MULTI_PROG("fexit"), .target = MULTI_TARGETS, .auto_attach = true},
	{.kind = "fsession_multi", .object = "tracing_multi.bpf.o", .program = MULTI_PROG("fsession"), .target = MULTI_TARGETS, .auto_attach = true},
	{.kind = "fentry_multi", .object = "tracing_multi.bpf.o", .program = "fentry_multi_bare", .target = MULTI_TARGETS},
	{.kind = "fentry_multi", .object = "tracing_multi.bpf.o", .program = "fentry_multi_bare", .target = "", .auto_attach = true, .fails = true},
	{.kind = "fentry_multi", .object = "tracing_multi.bpf.o", .program = "fentry_multi_bare", .target = "gobpfgo_no_such_function*", .fails = true},
	{.kind = "fentry_multi", .object = "tracing_multi.bpf.o", .program = "fentry_multi_bare", .target = "gobpfgo_no_such_module:f*", .fails = true},
};

/*
 * errno_value is the positive errno libbpf returned for a fails case, and
 * load_errno the one bpf_object__load returned for a case whose program the
 * running kernel refuses, such as a tracing multi program before Linux 7.2.
 * A tcx, netkit or netfilter case that attached records the link's
 * bpf_link_get_info_by_fd: link_type names the link type, and info holds the
 * interface and attach type of a tcx or netkit link or the hook of a
 * netfilter link.
 */
struct attach_result {
	bool supported;
	bool triggered;
	__u64 cookie;
	int errno_value;
	int load_errno;
	const char *link_type;
	struct bpf_link_info info;
};

__attribute__((noinline)) void oracle_uprobe_target(void) {
	asm volatile("" ::: "memory");
}

static bool is_kprobe(const struct attach_case *c) {
	return !strcmp(c->kind, "kprobe") || !strcmp(c->kind, "kretprobe");
}

static bool is_uprobe(const struct attach_case *c) {
	return !strcmp(c->kind, "uprobe") || !strcmp(c->kind, "uretprobe");
}

static bool is_ksyscall(const struct attach_case *c) {
	return !strcmp(c->kind, "ksyscall") || !strcmp(c->kind, "kretsyscall");
}

static bool is_uprobe_multi(const struct attach_case *c) {
	return !strcmp(c->kind, "uprobe_multi") || !strcmp(c->kind, "uretprobe_multi") || !strcmp(c->kind, "uprobe_session");
}

static bool is_kprobe_multi(const struct attach_case *c) {
	return !strcmp(c->kind, "kprobe_multi") || !strcmp(c->kind, "kretprobe_multi");
}

static bool is_tracing_multi(const struct attach_case *c) {
	return !strcmp(c->kind, "fentry_multi") || !strcmp(c->kind, "fexit_multi") || !strcmp(c->kind, "fsession_multi");
}

static bool is_net(const struct attach_case *c) {
	return !strcmp(c->kind, "tcx") || !strcmp(c->kind, "netkit") || !strcmp(c->kind, "netfilter");
}

/* send_datagram sends the datagram the tcx and netfilter programs count. */
static bool send_datagram(void) {
	struct sockaddr_in addr = {
		.sin_family = AF_INET,
		.sin_port   = htons(NET_TARGET_PORT),
	};
	char payload[NET_PAYLOAD_LEN] = {0};
	ssize_t sent;
	int fd;

	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	fd                   = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0)
		return false;

	sent = sendto(fd, payload, sizeof(payload), 0, (struct sockaddr *)&addr, sizeof(addr));
	close(fd);
	return sent == (ssize_t)sizeof(payload);
}

/*
 * target_ifindex returns the index of the interface a tcx or netkit case
 * names, 0 for an empty target, or -1 for an interface that does not exist.
 */
static int target_ifindex(const struct attach_case *c) {
	unsigned int ifindex;

	if (!c->target[0])
		return 0;

	ifindex = if_nametoindex(c->target);
	if (!ifindex) {
		fprintf(stderr, "interface %s: %s\n", c->target, strerror(errno));
		return -1;
	}
	return (int)ifindex;
}

/*
 * attach_net attaches a tcx, netkit or netfilter case. It returns NULL with
 * errno set to ENODEV when the target interface does not exist.
 */
static struct bpf_link *attach_net(const struct attach_case *c, struct bpf_program *prog) {
	int ifindex;

	if (!strcmp(c->kind, "netfilter")) {
		LIBBPF_OPTS(bpf_netfilter_opts, opts, .pf = c->netfilter.pf, .hooknum = c->netfilter.hooknum, .priority = c->netfilter.priority);

		return bpf_program__attach_netfilter(prog, c->netfilter.pf ? &opts : NULL);
	}

	ifindex = target_ifindex(c);
	if (ifindex < 0) {
		errno = ENODEV;
		return NULL;
	}

	if (!strcmp(c->kind, "tcx"))
		return bpf_program__attach_tcx(prog, ifindex, NULL);

	return bpf_program__attach_netkit(prog, ifindex, NULL);
}

/* record_link reads the type and target of a net case's link into result. */
static bool record_link(struct bpf_link *link, struct attach_result *result) {
	__u32 len = sizeof(result->info);

	memset(&result->info, 0, sizeof(result->info));
	if (bpf_link_get_info_by_fd(bpf_link__fd(link), &result->info, &len)) {
		fprintf(stderr, "link info: %s\n", strerror(errno));
		return false;
	}

	result->link_type = libbpf_bpf_link_type_str(result->info.type);
	if (!result->link_type) {
		fprintf(stderr, "link type %u has no name\n", result->info.type);
		return false;
	}
	return true;
}

static const char *mode_name(enum probe_attach_mode mode) {
	switch (mode) {
	case PROBE_ATTACH_MODE_DEFAULT:
		return "default";
	case PROBE_ATTACH_MODE_LEGACY:
		return "legacy";
	case PROBE_ATTACH_MODE_PERF:
		return "perf";
	case PROBE_ATTACH_MODE_LINK:
		return "link";
	}
	return "unknown";
}

static bool trigger_open(void) {
	int fd = open("/dev/null", O_RDONLY);

	if (fd < 0)
		return false;
	close(fd);
	return true;
}

/* read_exact reads exactly want from fd, the output of a loop target. */
static bool read_exact(int fd, const char *want) {
	char buf[16];
	size_t len = strlen(want);
	size_t got = 0;
	ssize_t n;

	if (len > sizeof(buf))
		return false;

	while (got < len) {
		n = read(fd, buf + got, len - got);
		if (n <= 0)
			return false;
		got += n;
	}
	return memcmp(buf, want, len) == 0;
}

/*
 * run_loop_target starts the loop target in prog_dir, waits until it is
 * ready, makes it fire its two loop_site_? functions once and closes its
 * input, after which it must exit with status 0.
 */
static bool run_loop_target(const char *prog_dir) {
	char path[PROG_DIR_MAX];
	int in[2], out[2];
	int status;
	bool ok;
	pid_t pid;

	if (snprintf(path, sizeof(path), "%s/%s", prog_dir, LOOP_TARGET) >= (int)sizeof(path))
		return false;

	if (pipe(in))
		return false;

	if (pipe(out)) {
		close(in[0]);
		close(in[1]);
		return false;
	}

	pid = fork();
	if (pid == 0) {
		dup2(in[0], STDIN_FILENO);
		dup2(out[1], STDOUT_FILENO);
		close(in[0]);
		close(in[1]);
		close(out[0]);
		close(out[1]);
		execl(path, path, (char *)NULL);
		_exit(127);
	}

	close(in[0]);
	close(out[1]);
	ok = pid > 0 && read_exact(out[0], "ready\n") && write(in[1], "x", 1) == 1 && read_exact(out[0], "fired\n");
	close(in[1]);
	close(out[0]);
	if (pid < 0)
		return false;

	if (waitpid(pid, &status, 0) != pid)
		return false;
	return ok && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

/*
 * read_iter creates an iterator from the iter link and reads it to the end.
 * The iterator program writes one record per map, so it must return data.
 */
static bool read_iter(struct bpf_link *link) {
	char buf[4096];
	size_t total = 0;
	ssize_t n;
	int fd;

	fd = bpf_iter_create(bpf_link__fd(link));
	if (fd < 0) {
		fprintf(stderr, "bpf_iter_create: %s\n", strerror(errno));
		return false;
	}

	while ((n = read(fd, buf, sizeof(buf))) > 0)
		total += n;
	close(fd);
	return n == 0 && total > 0;
}

/* trigger_ids calls getresuid and getresgid, the tracing multi targets. */
static bool trigger_ids(void) {
	uid_t ruid, euid, suid;
	gid_t rgid, egid, sgid;

	return syscall(SYS_getresuid, &ruid, &euid, &suid) == 0 && syscall(SYS_getresgid, &rgid, &egid, &sgid) == 0;
}

static bool trigger_case(const char *prog_dir, const struct attach_case *c, struct bpf_link *link) {
	if (is_uprobe(c)) {
		oracle_uprobe_target();
		return true;
	}

	if (is_ksyscall(c))
		return syscall(SYS_getpid) > 0;

	if (is_uprobe_multi(c))
		return run_loop_target(prog_dir);

	if (!strcmp(c->kind, "iter"))
		return read_iter(link);

	if (is_net(c))
		return send_datagram();

	if (is_tracing_multi(c))
		return trigger_ids();

	return trigger_open();
}

static struct bpf_object *open_case_object(const char *prog_dir, const struct attach_case *c) {
	char path[PROG_DIR_MAX];
	struct bpf_object *obj;
	long err;

	if (snprintf(path, sizeof(path), "%s/%s", prog_dir, c->object) >= (int)sizeof(path))
		return NULL;

	obj = bpf_object__open_file(path, NULL);
	err = libbpf_get_error(obj);
	if (err) {
		fprintf(stderr, "open %s: %s\n", path, strerror((int)-err));
		return NULL;
	}
	return obj;
}

static bool lookup_counter(struct bpf_object *obj, const char *map_name, __u64 *value) {
	struct bpf_map *map = bpf_object__find_map_by_name(obj, map_name);
	__u32 key           = 0;

	if (!map)
		return false;
	return bpf_map__lookup_elem(map, &key, sizeof(key), value, sizeof(*value), 0) == 0;
}

static struct bpf_link *attach_program(const struct attach_case *c, struct bpf_program *prog) {
	__u64 cookie = c->cookie ? BPF_COOKIE : 0;

	if (c->auto_attach)
		return bpf_program__attach(prog);

	if (is_kprobe(c)) {
		LIBBPF_OPTS(bpf_kprobe_opts, opts, .bpf_cookie = cookie, .retprobe = c->retprobe, .attach_mode = c->mode);

		return bpf_program__attach_kprobe_opts(prog, c->target, &opts);
	}

	if (!strcmp(c->kind, "tracepoint") || !strcmp(c->kind, "cookie")) {
		LIBBPF_OPTS(bpf_tracepoint_opts, opts, .bpf_cookie = cookie);

		return bpf_program__attach_tracepoint_opts(prog, c->category, c->target, &opts);
	}

	if (is_uprobe(c)) {
		LIBBPF_OPTS(bpf_uprobe_opts, opts, .bpf_cookie = cookie, .retprobe = c->retprobe, .func_name = c->target, .attach_mode = c->mode);

		return bpf_program__attach_uprobe_opts(prog, 0, "/proc/self/exe", 0, &opts);
	}

	if (!strcmp(c->kind, "fentry") || !strcmp(c->kind, "fexit"))
		return bpf_program__attach_trace(prog);

	if (!strcmp(c->kind, "lsm"))
		return bpf_program__attach_lsm(prog);

	if (!strcmp(c->kind, "raw_tracepoint"))
		return bpf_program__attach_raw_tracepoint(prog, c->target);

	if (is_kprobe_multi(c)) {
		LIBBPF_OPTS(bpf_kprobe_multi_opts, opts, .retprobe = c->retprobe, .unique_match = c->unique_match);

		return bpf_program__attach_kprobe_multi_opts(prog, c->target, &opts);
	}

	if (is_ksyscall(c)) {
		LIBBPF_OPTS(bpf_ksyscall_opts, opts, .bpf_cookie = cookie, .retprobe = c->retprobe);

		return bpf_program__attach_ksyscall(prog, c->target, &opts);
	}

	if (!strcmp(c->kind, "iter"))
		return bpf_program__attach_iter(prog, NULL);

	if (is_net(c))
		return attach_net(c, prog);

	if (is_tracing_multi(c))
		return bpf_program__attach_tracing_multi(prog, c->target, NULL);

	return NULL;
}

static bool unsupported_errno(long err) {
	return err == -EOPNOTSUPP || err == -EINVAL || err == -ENOENT || err == -ESRCH;
}

/*
 * finish_failing_case records the errno of a fails case, whose attach libbpf
 * must refuse.
 */
static bool finish_failing_case(const struct attach_case *c, struct bpf_link *link, long err, struct attach_result *result) {
	if (!err) {
		fprintf(stderr, "attach %s %s succeeded, want a failure\n", c->kind, c->target);
		bpf_link__destroy(link);
		return false;
	}
	result->errno_value = (int)-err;
	return true;
}

static bool run_attach_case(const char *prog_dir, const struct attach_case *c, struct attach_result *result) {
	struct bpf_object *obj;
	struct bpf_program *prog;
	struct bpf_link *link;
	__u64 value = 0;
	long err;

	memset(result, 0, sizeof(*result));

	obj = open_case_object(prog_dir, c);
	if (!obj)
		return false;

	prog = bpf_object__find_program_by_name(obj, c->program);
	if (!prog) {
		fprintf(stderr, "program %s not found\n", c->program);
		bpf_object__close(obj);
		return false;
	}
	if (c->cookie && (is_kprobe(c) || is_uprobe(c) || is_ksyscall(c))) {
		err = bpf_program__set_type(prog, BPF_PROG_TYPE_KPROBE);
		if (err) {
			fprintf(stderr, "retype %s: %s\n", c->program, strerror((int)-err));
			bpf_object__close(obj);
			return false;
		}
	}

	/*
	 * A kernel without the BPF LSM, BPF cookies, the netfilter program
	 * type or tracing multi links refuses the program.
	 */
	err = bpf_object__load(obj);
	if (err) {
		bpf_object__close(obj);
		if ((!strcmp(c->kind, "lsm") || c->cookie || is_net(c) || is_tracing_multi(c)) && unsupported_errno(err)) {
			result->load_errno = (int)-err;
			return true;
		}
		fprintf(stderr, "load %s: %s\n", c->object, strerror((int)-err));
		return false;
	}

	link = attach_program(c, prog);
	err  = libbpf_get_error(link);
	if (c->fails) {
		bool ok = finish_failing_case(c, link, err, result);

		bpf_object__close(obj);
		return ok;
	}

	if (err) {
		bpf_object__close(obj);
		if (!unsupported_errno(err)) {
			fprintf(stderr, "attach %s %s: %s\n", c->kind, mode_name(c->mode), strerror((int)-err));
			return false;
		}
		return true;
	}
	result->supported = true;

	if (is_net(c) && !record_link(link, result)) {
		bpf_link__destroy(link);
		bpf_object__close(obj);
		return false;
	}

	if (!trigger_case(prog_dir, c, link)) {
		fprintf(stderr, "trigger %s %s failed\n", c->kind, mode_name(c->mode));
		bpf_link__destroy(link);
		bpf_object__close(obj);
		return false;
	}

	if (!lookup_counter(obj, c->cookie ? COOKIE_MAP : COUNTS_MAP, &value)) {
		fprintf(stderr, "lookup %s failed\n", c->cookie ? COOKIE_MAP : COUNTS_MAP);
		bpf_link__destroy(link);
		bpf_object__close(obj);
		return false;
	}

	result->cookie = value;
	if (c->cookie)
		result->triggered = value == BPF_COOKIE;
	else
		result->triggered = value > 0;
	if (!result->triggered) {
		fprintf(stderr, "%s %s did not trigger\n", c->kind, mode_name(c->mode));
		bpf_link__destroy(link);
		bpf_object__close(obj);
		return false;
	}

	bpf_link__destroy(link);
	bpf_object__close(obj);
	return true;
}

/*
 * emit_link prints the type and target of a net case's link: the interface
 * and attach type of a tcx or netkit link, the hook of a netfilter link.
 */
static void emit_link(struct json *j, const struct attach_result *result) {
	const struct bpf_link_info *info = &result->info;

	json_obj_begin_compact(j, "link");
	json_str(j, "type", result->link_type);
	switch (info->type) {
	case BPF_LINK_TYPE_TCX:
		json_u32(j, "ifindex", info->tcx.ifindex);
		json_u32(j, "attach_type", info->tcx.attach_type);
		break;
	case BPF_LINK_TYPE_NETKIT:
		json_u32(j, "ifindex", info->netkit.ifindex);
		json_u32(j, "attach_type", info->netkit.attach_type);
		break;
	case BPF_LINK_TYPE_NETFILTER:
		json_u32(j, "pf", info->netfilter.pf);
		json_u32(j, "hooknum", info->netfilter.hooknum);
		json_s32(j, "priority", info->netfilter.priority);
		json_u32(j, "flags", info->netfilter.flags);
		break;
	default:
		break;
	}
	json_obj_end(j);
}

static void emit_netfilter_hook(struct json *j, const struct netfilter_hook *hook) {
	json_obj_begin_compact(j, "netfilter");
	json_u32(j, "pf", hook->pf);
	json_u32(j, "hooknum", hook->hooknum);
	json_s32(j, "priority", hook->priority);
	json_obj_end(j);
}

static void emit_case(struct json *j, const struct attach_case *c, const struct attach_result *result) {
	json_obj_begin(j, NULL);
	json_str(j, "kind", c->kind);
	json_str(j, "object", c->object);
	json_str(j, "program", c->program);
	if (c->category)
		json_str(j, "category", c->category);
	json_str(j, "target", c->target);
	json_str(j, "mode", mode_name(c->mode));
	json_bool(j, "retprobe", c->retprobe);
	json_bool(j, "cookie", c->cookie);
	json_bool(j, "auto", c->auto_attach);
	json_bool(j, "unique_match", c->unique_match);
	json_s32(j, "errno", result->errno_value);
	json_s32(j, "load_errno", result->load_errno);
	json_u64(j, "cookie_value", result->cookie);
	json_bool(j, "supported", result->supported);
	json_bool(j, "triggered", result->triggered);
	if (!strcmp(c->kind, "netfilter") && !c->auto_attach)
		emit_netfilter_hook(j, &c->netfilter);
	if (result->link_type)
		emit_link(j, result);
	json_obj_end(j);
}

int oracle_attach(const char *prog_dir) {
	struct oracle_meta meta = {.case_name = "attach", .version = true};
	char dir[PROG_DIR_MAX];
	struct json j;
	size_t i;
	bool ok;

	/*
	 * The uprobe multi sections name the loop target without a directory,
	 * so libbpf searches PATH for it; only the fixture directory is on it.
	 */
	if (!realpath(prog_dir, dir) || setenv("PATH", dir, 1)) {
		fprintf(stderr, "PATH %s: %s\n", prog_dir, strerror(errno));
		return 1;
	}

	json_init(&j, stdout);
	json_obj_begin(&j, NULL);
	oracle_meta(&j, &meta);
	json_arr_begin(&j, "cases");

	for (i = 0; i < ORACLE_ARRAY_SIZE(attach_cases); i++) {
		struct attach_result result;

		ok = run_attach_case(dir, &attach_cases[i], &result);
		if (!ok)
			return 1;
		emit_case(&j, &attach_cases[i], &result);
	}

	json_arr_end(&j);
	json_obj_end(&j);
	fputc('\n', stdout);
	return 0;
}
