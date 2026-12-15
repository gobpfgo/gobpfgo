// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include "oracle.h"

#include "btf.h"
#include "libbpf.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/utsname.h>

/*
 * The dump-data scenario runs btf_dump__dump_type_data on the global
 * variables of a type-zoo object and on a small synthetic BTF, and prints
 * for every case the BTF type id, the data, the option set, the return value
 * and the exact text libbpf printed.
 */

/* data_opts is one named btf_dump_type_data_opts setting. */
struct data_opts {
	const char *name;
	const char *indent_str;
	int indent_level;
	bool compact;
	bool skip_names;
	bool emit_zeroes;
	bool emit_strings;
};

/*
 * The option sets. A variable is dumped with the first PER_VAR_OPTS sets, a
 * data section with all of them.
 */
static const struct data_opts opt_sets[] = {
	{.name = "default"},
	{.name = "compact", .compact = true},
	{.name = "skip_names", .skip_names = true},
	{.name = "emit_zeroes", .emit_zeroes = true},
	{.name = "emit_strings", .emit_strings = true},
	{.name = "indent", .indent_str = "  ", .indent_level = 1},
	{.name = "empty_indent", .indent_str = "", .indent_level = 2},
	{.name = "long_indent", .indent_str = "0123456789abcdef0123456789ABCDEFxyz", .indent_level = 1},
	{.name = "wrapped_level", .indent_str = ">", .indent_level = 257},
	{.name = "negative_level", .indent_str = "<", .indent_level = -255},
	{.name = "everything", .compact = true, .skip_names = true, .emit_zeroes = true, .emit_strings = true},
};

#define PER_VAR_OPTS 5

/*
 * The variables whose data is also dumped cut short: empty, half and one
 * byte short, and the variables whose cut data is also dumped as strings.
 */
static const char *const truncated_vars[] = {
	"ints_v",
	"floats_v",
	"bits_v",
	"packed_v",
	"strings_v",
	"char_tail_v",
	"nested_v",
	"union_v",
	"color_v",
	"big64_v",
	"triple_v",
	"cb_v",
	"points_v",
	"message_v",
	"short_v",
};

static const char *const truncated_string_vars[] = {"strings_v", "message_v", "char_tail_v"};

/* The scratch buffer holds a case's data, aligned and zero past its end. */
static unsigned char scratch[16384] __attribute__((aligned(16)));

static FILE *capture;

static void capture_printf(void *ctx, const char *fmt, va_list args) {
	(void)ctx;
	vfprintf(capture, fmt, args);
}

/* machine returns the uname machine, the arch of the results that depend on it. */
static const char *machine(void) {
	static struct utsname uts;

	if (uname(&uts) != 0) {
		perror("uname");
		exit(1);
	}
	return uts.machine;
}

static const struct data_opts *find_opts(const char *name) {
	for (size_t i = 0; i < ORACLE_ARRAY_SIZE(opt_sets); i++) {
		if (strcmp(opt_sets[i].name, name) == 0)
			return &opt_sets[i];
	}
	fprintf(stderr, "dump-data: no option set %s\n", name);
	exit(1);
}

/* opt_sets_json prints the option sets the cases refer to by name. */
static void opt_sets_json(struct json *j) {
	json_arr_begin(j, "opts");
	for (size_t i = 0; i < ORACLE_ARRAY_SIZE(opt_sets); i++) {
		const struct data_opts *o = &opt_sets[i];

		json_obj_begin_compact(j, NULL);
		json_str(j, "name", o->name);
		json_bool(j, "indent_str_set", o->indent_str != NULL);
		json_str(j, "indent_str", o->indent_str);
		json_s32(j, "indent_level", o->indent_level);
		json_bool(j, "compact", o->compact);
		json_bool(j, "skip_names", o->skip_names);
		json_bool(j, "emit_zeroes", o->emit_zeroes);
		json_bool(j, "emit_strings", o->emit_strings);
		json_obj_end(j);
	}
	json_arr_end(j);
}

/*
 * dump_case dumps size bytes of data as type id with the option set o and
 * prints the case. arch names the machine when the result depends on it.
 */
static void dump_case(struct json *j, struct btf_dump *d, const char *name, __u32 id, const void *data, size_t size, const struct data_opts *o, const char *arch) {
	LIBBPF_OPTS(btf_dump_type_data_opts, opts, .indent_str = o->indent_str, .indent_level = o->indent_level, .compact = o->compact, .skip_names = o->skip_names, .emit_zeroes = o->emit_zeroes, .emit_strings = o->emit_strings);
	char *text      = NULL;
	size_t text_len = 0;
	int ret;

	if (size > sizeof(scratch) / 2) {
		fprintf(stderr, "dump-data: case %s has %zu bytes\n", name, size);
		exit(1);
	}
	memset(scratch, 0, sizeof(scratch));
	memcpy(scratch, data, size);

	capture = open_memstream(&text, &text_len);
	if (!capture) {
		perror("open_memstream");
		exit(1);
	}
	ret = btf_dump__dump_type_data(d, id, scratch, size, &opts);
	fclose(capture);

	json_obj_begin_compact(j, NULL);
	json_str(j, "name", name);
	json_u32(j, "type_id", id);
	json_hex(j, "data", data, size);
	json_str(j, "opts", o->name);
	if (arch)
		json_str(j, "arch", arch);
	json_s32(j, "ret", ret);
	json_str(j, "output", text);
	json_obj_end(j);
	free(text);
}

/* find_type returns the id of the first type of kind named name. */
static __u32 find_type(const struct btf *btf, const char *name, int kind) {
	for (__u32 id = 1; id < btf__type_cnt(btf); id++) {
		const struct btf_type *t = btf__type_by_id(btf, id);

		if (btf_kind(t) == kind && strcmp(btf__name_by_offset(btf, t->name_off), name) == 0)
			return id;
	}
	fprintf(stderr, "dump-data: no type %s of kind %d\n", name, kind);
	exit(1);
}

/* section_data returns the initial value of the data section map named sec. */
static const void *section_data(struct bpf_object *obj, const char *sec, size_t *size) {
	struct bpf_map *map = bpf_object__find_map_by_name(obj, sec);

	if (!map)
		return NULL;
	return bpf_map__initial_value(map, size);
}

/*
 * var_cases dumps each variable of the data section sec, its type with the
 * per-variable option sets and the variable itself with the default set, then
 * the whole section with every option set.
 */
static void var_cases(struct json *j, struct btf_dump *d, const struct btf *btf, __u32 sec_id, const unsigned char *data, size_t data_sz) {
	const struct btf_type *sec        = btf__type_by_id(btf, sec_id);
	const char *sec_name              = btf__name_by_offset(btf, sec->name_off);
	const struct btf_var_secinfo *vsi = btf_var_secinfos(sec);
	char name[128];

	for (__u32 i = 0; i < btf_vlen(sec); i++, vsi++) {
		const struct btf_type *var = btf__type_by_id(btf, vsi->type);
		const char *var_name       = btf__name_by_offset(btf, var->name_off);

		for (size_t k = 0; k < PER_VAR_OPTS; k++)
			dump_case(j, d, var_name, var->type, data + vsi->offset, vsi->size, &opt_sets[k], NULL);
		snprintf(name, sizeof(name), "var %s", var_name);
		dump_case(j, d, name, vsi->type, data + vsi->offset, vsi->size, &opt_sets[0], NULL);
	}

	for (size_t k = 0; k < ORACLE_ARRAY_SIZE(opt_sets); k++)
		dump_case(j, d, sec_name, sec_id, data, data_sz, &opt_sets[k], NULL);
}

/* var_data finds the variable named name in the .data section. */
static const struct btf_var_secinfo *var_data(const struct btf *btf, __u32 sec_id, const char *name) {
	const struct btf_type *sec        = btf__type_by_id(btf, sec_id);
	const struct btf_var_secinfo *vsi = btf_var_secinfos(sec);

	for (__u32 i = 0; i < btf_vlen(sec); i++, vsi++) {
		const struct btf_type *var = btf__type_by_id(btf, vsi->type);

		if (strcmp(btf__name_by_offset(btf, var->name_off), name) == 0)
			return vsi;
	}
	fprintf(stderr, "dump-data: no variable %s\n", name);
	exit(1);
}

/* truncated_case dumps the first size bytes of variable name. */
static void truncated_case(struct json *j, struct btf_dump *d, const struct btf *btf, __u32 sec_id, const unsigned char *data, const char *var_name, size_t size, const char *opts) {
	const struct btf_var_secinfo *vsi = var_data(btf, sec_id, var_name);
	const struct btf_type *var        = btf__type_by_id(btf, vsi->type);
	char name[128];

	snprintf(name, sizeof(name), "%s cut to %zu", var_name, size);
	dump_case(j, d, name, var->type, data + vsi->offset, size, find_opts(opts), NULL);
}

static void truncated_cases(struct json *j, struct btf_dump *d, const struct btf *btf, __u32 sec_id, const unsigned char *data, size_t data_sz) {
	for (size_t i = 0; i < ORACLE_ARRAY_SIZE(truncated_vars); i++) {
		size_t size = var_data(btf, sec_id, truncated_vars[i])->size;

		truncated_case(j, d, btf, sec_id, data, truncated_vars[i], 0, "default");
		truncated_case(j, d, btf, sec_id, data, truncated_vars[i], size / 2, "default");
		truncated_case(j, d, btf, sec_id, data, truncated_vars[i], size - 1, "default");
	}
	for (size_t i = 0; i < ORACLE_ARRAY_SIZE(truncated_string_vars); i++) {
		size_t size = var_data(btf, sec_id, truncated_string_vars[i])->size;

		truncated_case(j, d, btf, sec_id, data, truncated_string_vars[i], size / 2, "emit_strings");
		truncated_case(j, d, btf, sec_id, data, truncated_string_vars[i], size - 1, "emit_strings");
	}
	dump_case(j, d, ".data cut in half", sec_id, data, data_sz / 2, &opt_sets[0], NULL);
}

/*
 * refused_cases dumps types libbpf has no data format for, and ids outside
 * the table, with the start of .data as the data.
 */
static void refused_cases(struct json *j, struct btf_dump *d, const struct btf *btf, const unsigned char *data, size_t data_sz) {
	__u32 func_id = find_type(btf, "dump_data_prog", BTF_KIND_FUNC);
	const struct {
		const char *name;
		__u32 id;
	} cases[] = {
		{"void", 0},
		{"past the last type", btf__type_cnt(btf)},
		{"forward declaration", find_type(btf, "never_defined", BTF_KIND_FWD)},
		{"function", func_id},
		{"function prototype", btf__type_by_id(btf, func_id)->type},
		{"struct decl tag", find_type(btf, "struct_tag", BTF_KIND_DECL_TAG)},
		{"member decl tag", find_type(btf, "field_tag", BTF_KIND_DECL_TAG)},
	};

	for (size_t i = 0; i < ORACLE_ARRAY_SIZE(cases); i++)
		dump_case(j, d, cases[i].name, cases[i].id, data, data_sz, &opt_sets[0], NULL);
}

static void btf_hex(struct json *j, const struct btf *btf) {
	__u32 size;
	const void *raw = btf__raw_data(btf, &size);

	json_hex(j, "btf", raw, size);
}

static struct btf_dump *new_dump(struct btf *btf) {
	struct btf_dump *d = btf_dump__new(btf, capture_printf, NULL, NULL);

	if (libbpf_get_error(d)) {
		fprintf(stderr, "btf_dump__new failed\n");
		exit(1);
	}
	return d;
}

/*
 * object_group dumps the zoo object's data sections, after libbpf's open has
 * fixed the DATASEC sizes and variable offsets, with one dumper for every
 * case, so name resolution carries over from case to case as in libbpf.
 */
static void object_group(struct json *j, const char *path) {
	static const char *const sections[] = {".data", ".rodata", ".bss"};
	struct bpf_object *obj              = bpf_object__open_file(path, NULL);
	const unsigned char *data;
	struct btf_dump *d;
	struct btf *btf;
	size_t data_sz;
	__u32 data_id;

	if (libbpf_get_error(obj)) {
		fprintf(stderr, "open %s failed\n", path);
		exit(1);
	}
	btf = bpf_object__btf(obj);
	d   = new_dump(btf);

	json_obj_begin(j, NULL);
	json_str(j, "name", oracle_basename(path));
	btf_hex(j, btf);
	json_arr_begin(j, "cases");
	for (size_t i = 0; i < ORACLE_ARRAY_SIZE(sections); i++) {
		size_t size;
		const void *sec_data = section_data(obj, sections[i], &size);

		if (!sec_data) {
			fprintf(stderr, "dump-data: no %s map\n", sections[i]);
			exit(1);
		}
		var_cases(j, d, btf, find_type(btf, sections[i], BTF_KIND_DATASEC), sec_data, size);
	}
	data_id = find_type(btf, ".data", BTF_KIND_DATASEC);
	data    = section_data(obj, ".data", &data_sz);
	truncated_cases(j, d, btf, data_id, data, data_sz);
	refused_cases(j, d, btf, data, data_sz);
	json_arr_end(j);
	json_obj_end(j);

	btf_dump__free(d);
	bpf_object__close(obj);
}

/* long_double_bytes returns the bytes of v, zero past the value. */
static void long_double_bytes(long double v, unsigned char out[16]) {
	union {
		long double v;
		unsigned char b[16];
	} u;

	memset(&u, 0, sizeof(u));
	u.v = v;
	memcpy(out, u.b, 16);
}

/* synthetic_types are the ids of the synthetic group's types. */
struct synthetic_types {
	int int_id;
	int ld_id;
	int half_id;
	int ext_id;
	int struct_id;
	int array_id;
	int first_dup_id;
	int second_dup_id;
	int typedef_id;
	int ptr_id;
	int attr_id;
};

/*
 * add_synthetic_types builds every type before the dumper exists, because
 * btf_dump__dump_type_data does not grow the dumper's per-type state: a
 * 16-byte long double, floats of sizes libbpf has no format for, two
 * structs of one name, a typedef and a pointer through type tags and an
 * attribute type tag.
 */
static void add_synthetic_types(struct btf *btf, struct synthetic_types *ids) {
	int char_id;

	ids->int_id  = btf__add_int(btf, "int", 4, BTF_INT_SIGNED);
	ids->ld_id   = btf__add_float(btf, "long double", 16);
	ids->half_id = btf__add_float(btf, "half", 2);
	ids->ext_id  = btf__add_float(btf, "ext12", 12);
	btf__add_int(btf, "long", 8, BTF_INT_SIGNED);
	ids->struct_id = btf__add_struct(btf, "with_ld", 32);
	btf__add_field(btf, "a", ids->int_id, 0, 0);
	btf__add_field(btf, "b", ids->ld_id, 128, 0);
	char_id       = btf__add_int(btf, "uchar", 1, BTF_INT_CHAR);
	ids->array_id = btf__add_array(btf, ids->int_id, char_id, 4);

	ids->first_dup_id = btf__add_struct(btf, "dup", 4);
	btf__add_field(btf, "a", ids->int_id, 0, 0);
	ids->second_dup_id = btf__add_struct(btf, "dup", 8);
	btf__add_field(btf, "a", ids->int_id, 0, 0);
	btf__add_field(btf, "b", ids->int_id, 32, 0);
	ids->typedef_id = btf__add_typedef(btf, "tagged_int", btf__add_type_tag(btf, "user", ids->int_id));
	ids->ptr_id     = btf__add_ptr(btf, btf__add_type_tag(btf, "rcu", ids->int_id));
	ids->attr_id    = btf__add_type_attr(btf, "aligned(4)", ids->int_id);
	if (ids->array_id < 0 || ids->attr_id < 0) {
		fprintf(stderr, "dump-data: synthetic BTF failed\n");
		exit(1);
	}
}

/*
 * long_double_cases dumps 16-byte long doubles, whose text depends on the
 * machine's long double format.
 */
static void long_double_cases(struct json *j, struct btf_dump *d, const struct synthetic_types *ids, const char *arch) {
	static const long double values[] = {1.5L, -0.1L, 1e30L, 0.0078125L};
	unsigned char data[32];
	char name[64];

	for (size_t i = 0; i < ORACLE_ARRAY_SIZE(values); i++) {
		long_double_bytes(values[i], data);
		snprintf(name, sizeof(name), "long double %zu", i);
		dump_case(j, d, name, ids->ld_id, data, 16, &opt_sets[0], arch);
	}
	long_double_bytes(__builtin_infl(), data);
	dump_case(j, d, "long double inf", ids->ld_id, data, 16, &opt_sets[0], arch);
	long_double_bytes(-__builtin_nanl(""), data);
	dump_case(j, d, "long double -nan", ids->ld_id, data, 16, &opt_sets[0], arch);

	memset(data, 0, sizeof(data));
	data[0] = 9;
	long_double_bytes(2.5L, data + 16);
	dump_case(j, d, "struct with long double", ids->struct_id, data, 32, &opt_sets[0], arch);
}

/*
 * named_cases dumps the float sizes without a format, a char-encoded array,
 * the two structs of one name, whose casts tell them apart as dup and
 * dup___2 in the order the dumper meets them, and the tagged types.
 */
static void named_cases(struct json *j, struct btf_dump *d, const struct synthetic_types *ids) {
	static const unsigned char ints[8] = {1, 0, 0, 0, 2, 0, 0, 0};
	unsigned char data[16];

	memset(data, 0x41, sizeof(data));
	dump_case(j, d, "half float", ids->half_id, data, 2, &opt_sets[0], NULL);
	dump_case(j, d, "12-byte float", ids->ext_id, data, 12, &opt_sets[0], NULL);
	memcpy(data, "hey", 4);
	dump_case(j, d, "char-encoded array", ids->array_id, data, 4, &opt_sets[0], NULL);
	dump_case(j, d, "second dup struct", ids->second_dup_id, ints, 8, &opt_sets[0], NULL);
	dump_case(j, d, "first dup struct", ids->first_dup_id, ints, 4, &opt_sets[0], NULL);
	dump_case(j, d, "typedef of a type tag", ids->typedef_id, ints, 4, &opt_sets[0], NULL);
	dump_case(j, d, "pointer to a type tag", ids->ptr_id, ints, 8, &opt_sets[0], NULL);
	dump_case(j, d, "attribute type tag", ids->attr_id, ints, 4, &opt_sets[0], NULL);
}

/* synthetic_group dumps the types a BPF object cannot have. */
static void synthetic_group(struct json *j, const char *arch) {
	struct btf *btf = btf__new_empty();
	struct synthetic_types ids;
	struct btf_dump *d;

	add_synthetic_types(btf, &ids);
	d = new_dump(btf);

	json_obj_begin(j, NULL);
	json_str(j, "name", "synthetic");
	btf_hex(j, btf);
	json_arr_begin(j, "cases");
	long_double_cases(j, d, &ids, arch);
	named_cases(j, d, &ids);
	json_arr_end(j);
	json_obj_end(j);

	btf_dump__free(d);
	btf__free(btf);
}

/*
 * enum_group dumps the enum values whose name lookup depends on how a 32-bit
 * enumerator is widened: an unsigned enum's value with bit 31 set, which
 * libbpf stores in the signed btf_enum field, named and unnamed, at the top
 * level and as a member.
 */
static void enum_group(struct json *j) {
	static const unsigned char high[8]  = {0, 0, 0, 0x80, 0, 0, 0, 0x80};
	static const unsigned char other[4] = {1, 0, 0, 0x80};
	struct btf *btf                     = btf__new_empty();
	struct btf_dump *d;
	int ue_id, holder_id;

	ue_id = btf__add_enum(btf, "ue", 4);
	btf__add_enum_value(btf, "UE_HIGH", 0x80000000LL);
	holder_id = btf__add_struct(btf, "ue_holder", 8);
	btf__add_field(btf, "a", ue_id, 0, 0);
	btf__add_field(btf, "b", ue_id, 32, 0);
	if (holder_id < 0) {
		fprintf(stderr, "dump-data: enum BTF failed\n");
		exit(1);
	}
	d = new_dump(btf);

	json_obj_begin(j, NULL);
	json_str(j, "name", "enums");
	btf_hex(j, btf);
	json_arr_begin(j, "cases");
	dump_case(j, d, "unsigned enum with bit 31", ue_id, high, 4, &opt_sets[0], NULL);
	dump_case(j, d, "unsigned enum unnamed with bit 31", ue_id, other, 4, &opt_sets[0], NULL);
	dump_case(j, d, "unsigned enum members with bit 31", holder_id, high, 8, &opt_sets[0], NULL);
	json_arr_end(j);
	json_obj_end(j);

	btf_dump__free(d);
	btf__free(btf);
}

/*
 * bitfield_group dumps bitfields whose bytes are not the bytes of their
 * type: two zero enum bitfields beside a set bit, as in struct fs_context,
 * a one-byte bitfield of a packed struct that crosses into the next byte,
 * and a 64-bit bitfield that starts one bit into its first byte and so
 * spans nine bytes.
 */
static void bitfield_group(struct json *j) {
	static const unsigned char beside[4] = {0, 0, 1, 0};
	static const unsigned char across[2] = {0x80, 0x01};
	static const unsigned char nine[16]  = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
	struct btf *btf                      = btf__new_empty();
	struct btf_dump *d;
	int uint_id, uchar_id, u64_id, purpose_id, fsc_id, across_id, nine_id;

	uint_id    = btf__add_int(btf, "unsigned int", 4, 0);
	uchar_id   = btf__add_int(btf, "unsigned char", 1, 0);
	u64_id     = btf__add_int(btf, "u64", 8, 0);
	purpose_id = btf__add_enum(btf, "fsc_purpose", 4);
	btf__add_enum_value(btf, "FSC_MOUNT", 1);
	btf__add_enum_value(btf, "FSC_REMOUNT", 2);
	fsc_id = btf__add_struct(btf, "fsc", 4);
	btf__add_field(btf, "purpose", purpose_id, 0, 8);
	btf__add_field(btf, "phase", purpose_id, 8, 8);
	btf__add_field(btf, "need_free", uint_id, 16, 1);
	across_id = btf__add_struct(btf, "across", 2);
	btf__add_field(btf, "a", uchar_id, 0, 7);
	btf__add_field(btf, "b", uchar_id, 7, 2);
	nine_id = btf__add_struct(btf, "nine", 16);
	btf__add_field(btf, "x", u64_id, 1, 64);
	if (nine_id < 0) {
		fprintf(stderr, "dump-data: bitfield BTF failed\n");
		exit(1);
	}
	d = new_dump(btf);

	json_obj_begin(j, NULL);
	json_str(j, "name", "bitfields");
	btf_hex(j, btf);
	json_arr_begin(j, "cases");
	dump_case(j, d, "zero enum bitfields beside a set bit", fsc_id, beside, 4, &opt_sets[0], NULL);
	dump_case(j, d, "bitfield across a byte", across_id, across, 2, &opt_sets[0], NULL);
	dump_case(j, d, "bitfield over nine bytes", nine_id, nine, 16, &opt_sets[0], NULL);
	json_arr_end(j);
	json_obj_end(j);

	btf_dump__free(d);
	btf__free(btf);
}

int oracle_dump_data(const char *path) {
	struct oracle_meta meta = {.case_name = "dump-data", .commit = true};
	struct json j;

	libbpf_set_print(NULL);
	json_init(&j, stdout);
	json_obj_begin(&j, NULL);
	oracle_meta(&j, &meta);
	opt_sets_json(&j);
	json_arr_begin(&j, "groups");
	object_group(&j, path);
	synthetic_group(&j, machine());
	enum_group(&j);
	bitfield_group(&j);
	json_arr_end(&j);
	json_obj_end(&j);
	return 0;
}
