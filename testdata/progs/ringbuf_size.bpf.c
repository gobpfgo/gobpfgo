// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include <linux/bpf.h>
#include <bpf_helpers.h>

/* Ring buffer and user ring buffer maps whose max_entries the open rounds
 * up to a power-of-2 multiple of the page size, and an array it leaves
 * alone. With 4 KiB pages: rb_pow2 is already 4 pages and stays, rb_odd
 * becomes 8 KiB, rb_pages3 4 pages, rb_one 1 page and urb_odd 32 KiB;
 * rb_zero stays 0; rb_top becomes 2 GiB, the largest such multiple that fits
 * in 32 bits, and rb_past and rb_max, past it, stay as declared. The root
 * test does not create the maps whose size the kernel refuses.
 *
 * __uint declares a pointer to an int array of the given length, and the
 * kernel refuses a BTF array of more than 4 GiB, so the sizes past 1 Gi
 * entries are char arrays: libbpf reads only the array's length.
 */

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 16384);
} rb_pow2 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 5000);
} rb_odd SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 12288);
} rb_pages3 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1);
} rb_one SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 0);
} rb_zero SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	char (*max_entries)[0x7fffffff];
} rb_top SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	char (*max_entries)[0x80000001];
} rb_past SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	char (*max_entries)[0xffffffff];
} rb_max SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_USER_RINGBUF);
	__uint(max_entries, 20000);
} urb_odd SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 5000);
	__type(key, __u32);
	__type(value, __u32);
} array_odd SEC(".maps");

char LICENSE[] SEC("license") = "GPL";
