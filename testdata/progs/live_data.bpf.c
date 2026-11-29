// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>

/* Global data that user space reads and writes through the internal maps'
 * memory after the load. read_globals copies every value it reads into seen
 * and counts its runs in live_bss.runs, which user space reads back from the
 * mapped .bss. Each section holds one variable, so every value is at offset
 * 0 of its map, except in .bss.
 */

/* .data: writable through the mapping after the load. */
__u64 data_value = 0x1111111111111111ULL;

/* .bss: tgid limits read_globals to the test's process and is 0 until user
 * space writes it through the mapping, so the program does nothing before;
 * value is written the same way, and runs is what the program writes back.
 */
struct live_bss {
	__u64 tgid;
	__u64 value;
	__u64 runs;
} live_bss;

/* .rodata: read-only for programs, frozen and mapped read-only. */
const volatile __u64 rodata_value = 0x2222222222222222ULL;

/* .kconfig: the open options give its value, and the load freezes the map
 * and maps it read-only.
 */
extern unsigned int CONFIG_GOBPFGO_LIVE __kconfig;

/* .data.static holds only a static variable, so its map is not mmapable and
 * has no initial value after the load.
 */
static volatile __u64 static_value SEC(".data.static") = 0x3333333333333333ULL;

/* seen[i] holds the i-th value read_globals read. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 5);
	__type(key, __u32);
	__type(value, __u64);
} seen SEC(".maps");

static __always_inline void record(__u32 slot, __u64 value) {
	bpf_map_update_elem(&seen, &slot, &value, BPF_ANY);
}

SEC("tp/syscalls/sys_enter_getppid")
int read_globals(void *ctx) {
	if ((bpf_get_current_pid_tgid() >> 32) != live_bss.tgid)
		return 0;

	record(0, data_value);
	record(1, live_bss.value);
	record(2, rodata_value);
	record(3, CONFIG_GOBPFGO_LIVE);
	record(4, static_value);
	live_bss.runs++;
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
