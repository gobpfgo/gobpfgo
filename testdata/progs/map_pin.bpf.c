// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>

/* Maps for the pin root tests. plain has no pinning member and unpinned
 * asks for LIBBPF_PIN_NONE; pinned asks for LIBBPF_PIN_BY_NAME, so the
 * load takes the map pinned at <pin root>/pinned, or creates the map and
 * pins it there. count_pinned adds one to element 0 of pinned on each
 * getppid of the test's process, so a test can see which kernel map the
 * loaded program uses.
 */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} plain SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
	__uint(pinning, LIBBPF_PIN_NONE);
} unpinned SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, __u64);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} pinned SEC(".maps");

/* target_tgid limits count_pinned to the test's process. */
const volatile __u32 target_tgid;

SEC("tp/syscalls/sys_enter_getppid")
int count_pinned(void *ctx) {
	__u32 key = 0;
	__u64 *value;

	if ((bpf_get_current_pid_tgid() >> 32) != target_tgid)
		return 0;

	value = bpf_map_lookup_elem(&pinned, &key);
	if (value)
		__sync_fetch_and_add(value, 1);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
