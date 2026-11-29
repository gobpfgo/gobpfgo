// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

// Type zoo for the typed-data dump oracle. Every global is initialized with
// values that reach one path of btf_dump__dump_type_data: integers of each
// size and sign, booleans, printable and other chars, enums and enum64 with
// and without a matching name, floats with special values, pointers,
// aligned and packed, arrays of chars, numbers and structs, nested and
// anonymous structs and unions, bitfields, typedefs and type tags. The
// object is never loaded.

#include <linux/bpf.h>
#include <bpf_helpers.h>

#define __decl_tag(name) __attribute__((btf_decl_tag(name)))
#define __type_tag(name) __attribute__((btf_type_tag(name)))

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef signed char s8;
typedef short s16;
typedef int s32;
typedef long long s64;

enum color {
	COLOR_RED,
	COLOR_GREEN = 5,
	COLOR_BLUE,
};

enum signed_color {
	SIGNED_NEG = -2,
	SIGNED_POS = 2,
};

enum big64 {
	BIG64_ONE  = 1ULL,
	BIG64_HIGH = 0x100000000ULL,
};

enum signed64 {
	SIGNED64_NEG = -0x100000000LL,
	SIGNED64_POS = 1,
};

enum small8 {
	SMALL8_ONE = 1,
} __attribute__((mode(byte)));

typedef enum color color_t;
typedef u32 u32_array[3];
typedef int (*callback_t)(int);

struct point {
	s32 x;
	s32 y;
};

typedef struct point point_t;

struct ints {
	_Bool flag;
	_Bool off;
	char c;
	char nul;
	char np;
	signed char sc;
	unsigned char uc;
	s16 s16v;
	u16 u16v;
	s32 s32v;
	u32 u32v;
	s64 s64v;
	u64 u64v;
	long lv;
	unsigned long ulv;
	__int128 i128_small;
	__int128 i128_big;
	unsigned __int128 u128;
};

struct floats {
	float f;
	double d;
	long double ld;
	float neg_zero;
	double inf;
	double neg_inf;
	double nan;
	double neg_nan;
	float tiny;
	double big;
	double tie;
	double zero;
};

struct bits {
	unsigned int a : 3;
	unsigned int b : 5;
	signed int c : 4;
	unsigned int d : 7;
	u64 wide : 40;
	enum color e : 4;
	enum signed_color sc : 3;
	unsigned int zero : 2;
};

struct packed_sample {
	u8 a;
	u32 b;
	void *p;
	u64 q;
	enum color e;
	enum signed_color se;
	float f;
	u16 h;
	void *null_p;
	enum big64 big;
} __attribute__((packed));

struct strings {
	char name[8];
	char full[4];
	char odd[6];
	char empty[4];
	char grid[2][4];
	u8 bytes[4];
	u8 after;
	s32 nums[4];
	s32 zeros[3];
};

struct char_tail {
	char tag[4];
	u8 marker;
	u8 nul;
	u8 tail;
	s32 later[3];
};

struct nested {
	struct point origin;
	point_t corners[2];
	struct {
		s32 w;
		s32 h;
	} size;
	union {
		u32 u;
		s32 i;
	};
	struct point zero;
	color_t color;
	u32_array triple;
};

union sample_union {
	u32 u;
	s32 i;
	u8 bytes[4];
};

struct flex {
	u32 len;
	u8 data[];
};

struct empty {};

struct tagged {
	int value __decl_tag("field_tag");
	int __type_tag("user") * ptr;
	const volatile u32 cv;
} __decl_tag("struct_tag");

struct fn_holder {
	callback_t cb;
	int (*direct)(int);
	void *opaque;
};

struct never_defined;

struct ints ints_v = {
	.flag       = 1,
	.c          = 'A',
	.np         = 7,
	.sc         = -5,
	.uc         = 200,
	.s16v       = -1234,
	.u16v       = 65535,
	.s32v       = -123456,
	.u32v       = 4000000000U,
	.s64v       = -9000000000LL,
	.u64v       = 18000000000000000000ULL,
	.lv         = -1,
	.ulv        = 1,
	.i128_small = 0x1234,
	.i128_big   = ((__int128)0x10 << 64) | 0xff,
	.u128       = ((unsigned __int128)1 << 127),
};

struct floats floats_v = {
	.f        = 1.5f,
	.d        = -2.25,
	.ld       = 3.0,
	.neg_zero = -0.0f,
	.inf      = __builtin_inf(),
	.neg_inf  = -__builtin_inf(),
	.nan      = __builtin_nan(""),
	.neg_nan  = -__builtin_nan(""),
	.tiny     = 1e-7f,
	.big      = 1e20,
	.tie      = 0.0078125,
};

struct bits bits_v = {
	.a    = 5,
	.b    = 17,
	.c    = -1,
	.d    = 100,
	.wide = 0xabcdef1234ULL,
	.e    = COLOR_GREEN,
	.sc   = SIGNED_NEG,
};

struct packed_sample packed_v = {
	.a   = 1,
	.b   = 0xdeadbeef,
	.p   = (void *)0x1234,
	.q   = 0x0102030405060708ULL,
	.e   = COLOR_BLUE,
	.se  = SIGNED_NEG,
	.f   = 0.5f,
	.h   = 7,
	.big = BIG64_HIGH,
};

struct strings strings_v = {
	.name  = "hi",
	.full  = {'a', 'b', 'c', 'd'},
	.odd   = {'a', 1, 0x7f, 'z'},
	.grid  = {"ab", "cde"},
	.bytes = {'x', 0, 'y', 0},
	.after = 'Q',
	.nums  = {0, 1, 0, 2},
};

struct char_tail char_tail_v = {
	.tag    = {'o', 'k', 0, 0},
	.marker = 'M',
	.tail   = 'T',
	.later  = {0, 5, 0},
};

struct nested nested_v = {
	.origin  = {1, -1},
	.corners = {{0, 0}, {10, 20}},
	.size    = {3, 4},
	.u       = 0xffffffff,
	.color   = COLOR_BLUE,
	.triple  = {7, 0, 9},
};

union sample_union union_v = {.u = 0x01020304};
struct flex flex_v         = {.len = 3};
struct empty empty_v;
struct point zero_point_v;
struct tagged tagged_v               = {.value = 7, .ptr = (void *)0x1000, .cv = 9};
struct fn_holder fn_v                = {.cb = (callback_t)0x2000, .opaque = (void *)0x3000};
enum color color_v                   = COLOR_GREEN;
enum color color_unknown_v           = 7;
enum signed_color signed_v           = SIGNED_NEG;
enum signed_color signed_x_v         = -5;
enum big64 big64_v                   = BIG64_HIGH;
enum big64 big64_unknown_v           = 0x200000000ULL;
enum signed64 signed64_v             = SIGNED64_NEG;
enum signed64 signed64_x_v           = -3;
enum small8 small8_v                 = SMALL8_ONE;
color_t color_typedef_v              = COLOR_BLUE;
u32_array triple_v                   = {1, 2, 3};
callback_t cb_v                      = (callback_t)0x4000;
int __type_tag("user") *tagged_ptr_v = (void *)0x5000;
void *null_ptr_v;
struct never_defined *never_v;
point_t points_v[3]                                = {{1, 2}, {0, 0}, {3, 4}};
char message_v[16]                                 = "hello";
char unterminated_v[3]                             = {'a', 'b', 'c'};
u8 counter_v                                       = 3;
s16 short_v                                        = -2;
static volatile s32 static_v __attribute__((used)) = 11;

const volatile u32 ro_v              = 42;
const volatile struct point ro_point = {-1, 1};

SEC("kprobe/do_sys_openat2")
int dump_data_prog(void *ctx) {
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
