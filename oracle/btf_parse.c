// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include "oracle.h"

#include "btf.h"
#include "libbpf.h"

#include <linux/btf.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * The btf-parse scenario builds BTF blobs with libbpf's btf__add_* calls,
 * which take any type ID a BTF can hold, patches some of their headers and
 * name offsets, and prints what btf__new, which ends with btf_sanity_check,
 * makes of each: the errno and libbpf's first warning. For blobs with a
 * kind layout section, in both byte orders, it also prints the bytes
 * btf__raw_data gives after btf__new, after btf__add_ptr and btf__add_var,
 * which make libbpf re-encode the parsed BTF, and after btf__dedup of
 * another parsed copy.
 */

/* add keeps the first error of a sequence of btf__add_* calls and returns the
 * call's result.
 */
static int add(int *err, int ret) {
	if (ret < 0 && !*err)
		*err = ret;
	return ret;
}

/* Where a reference case puts its type ID: the type of a PTR, TYPEDEF,
 * modifier, tag, VAR or FUNC, an array's element or index, a member, a
 * parameter, a prototype's return type or a DATASEC variable.
 */
enum ref_slot {
	REF_PTR,
	REF_TYPEDEF,
	REF_VOLATILE,
	REF_CONST,
	REF_RESTRICT,
	REF_TYPE_TAG,
	REF_DECL_TAG,
	REF_VAR,
	REF_FUNC,
	REF_ARRAY_ELEM,
	REF_ARRAY_INDEX,
	REF_MEMBER,
	REF_PARAM,
	REF_RETURN,
	REF_DATASEC_VAR,
};

/* add_ref adds a type that refers to ref in slot, after the int that is type
 * 1, and returns the first error.
 */
static int add_ref(struct btf *btf, enum ref_slot slot, int ref) {
	int err = 0;

	add(&err, btf__add_int(btf, "int", 4, BTF_INT_SIGNED));
	switch (slot) {
	case REF_PTR:
		add(&err, btf__add_ptr(btf, ref));
		break;
	case REF_TYPEDEF:
		add(&err, btf__add_typedef(btf, "t", ref));
		break;
	case REF_VOLATILE:
		add(&err, btf__add_volatile(btf, ref));
		break;
	case REF_CONST:
		add(&err, btf__add_const(btf, ref));
		break;
	case REF_RESTRICT:
		add(&err, btf__add_restrict(btf, ref));
		break;
	case REF_TYPE_TAG:
		add(&err, btf__add_type_tag(btf, "tag", ref));
		break;
	case REF_DECL_TAG:
		add(&err, btf__add_decl_tag(btf, "tag", ref, -1));
		break;
	case REF_VAR:
		add(&err, btf__add_var(btf, "v", BTF_VAR_GLOBAL_ALLOCATED, ref));
		break;
	case REF_FUNC:
		add(&err, btf__add_func(btf, "f", BTF_FUNC_GLOBAL, ref));
		break;
	case REF_ARRAY_ELEM:
		add(&err, btf__add_array(btf, 1, ref, 2));
		break;
	case REF_ARRAY_INDEX:
		add(&err, btf__add_array(btf, ref, 1, 2));
		break;
	case REF_MEMBER:
		add(&err, btf__add_struct(btf, "s", 8));
		add(&err, btf__add_field(btf, "a", 1, 0, 0));
		add(&err, btf__add_field(btf, "b", ref, 32, 0));
		break;
	case REF_PARAM:
		add(&err, btf__add_func_proto(btf, 1));
		add(&err, btf__add_func_param(btf, "x", ref));
		break;
	case REF_RETURN:
		add(&err, btf__add_func_proto(btf, ref));
		add(&err, btf__add_func_param(btf, "x", 1));
		break;
	case REF_DATASEC_VAR:
		add(&err, btf__add_var(btf, "v", BTF_VAR_GLOBAL_ALLOCATED, 1));
		add(&err, btf__add_datasec(btf, ".data", 8));
		add(&err, btf__add_datasec_var_info(btf, 2, 0, 4));
		add(&err, btf__add_datasec_var_info(btf, ref, 4, 4));
		break;
	}
	return err;
}

/* A reference case refers to ref in slot. Type IDs from 99 are past the
 * table; ID 2 is the referring type itself, or the first type after the int.
 */
struct ref_case {
	const char *name;
	enum ref_slot slot;
	int ref;
};

static const struct ref_case ref_cases[] = {
	{"ptr_void", REF_PTR, 0},
	{"ptr_self", REF_PTR, 2},
	{"ptr_type_cnt", REF_PTR, 3},
	{"ptr_past", REF_PTR, 99},
	{"typedef_past", REF_TYPEDEF, 99},
	{"volatile_past", REF_VOLATILE, 99},
	{"const_past", REF_CONST, 99},
	{"restrict_past", REF_RESTRICT, 99},
	{"type_tag_past", REF_TYPE_TAG, 99},
	{"decl_tag_past", REF_DECL_TAG, 99},
	{"var_past", REF_VAR, 99},
	{"func_past", REF_FUNC, 99},
	{"func_not_proto", REF_FUNC, 1},
	{"array_elem_past", REF_ARRAY_ELEM, 99},
	{"array_index_past", REF_ARRAY_INDEX, 99},
	{"member_past", REF_MEMBER, 99},
	{"param_past", REF_PARAM, 99},
	{"return_past", REF_RETURN, 99},
	{"datasec_var_past", REF_DATASEC_VAR, 99},
};

/* build_plain adds an int, a pointer to it, a struct with one int member,
 * an enum with one value and a prototype with one parameter, so a patch can
 * break any name offset or section bound of a blob without a layout.
 */
static int build_plain(struct btf *btf) {
	int err = 0;

	add(&err, btf__add_int(btf, "int", 4, BTF_INT_SIGNED));
	add(&err, btf__add_ptr(btf, 1));
	add(&err, btf__add_struct(btf, "s", 4));
	add(&err, btf__add_field(btf, "a", 1, 0, 0));
	add(&err, btf__add_enum(btf, "e", 4));
	add(&err, btf__add_enum_value(btf, "A", 1));
	add(&err, btf__add_func_proto(btf, 1));
	add(&err, btf__add_func_param(btf, "x", 1));
	return err;
}

/* build_dups adds an int, a struct, two pointers and the same three types
 * again, so the dedup has something to merge.
 */
static int build_dups(struct btf *btf) {
	int err = 0;
	int i;

	for (i = 0; i < 2; i++) {
		int id = add(&err, btf__add_int(btf, "int", 4, BTF_INT_SIGNED));

		add(&err, btf__add_struct(btf, "s", 4));
		add(&err, btf__add_field(btf, "a", id, 0, 0));
		add(&err, btf__add_ptr(btf, id));
	}
	return err;
}

/* The offsets the patches rewrite in a blob of build_plain with a 32-byte
 * header: the name of the int, type 1, right after the header; the
 * struct's member name, after the int's 16 bytes, the pointer's 12 and the
 * struct's own 12; the enum's value name, after the member's 12 and the
 * enum's own 12; and the parameter's name, after the value's 8 and the
 * prototype's own 12.
 */
#define PLAIN_INT_NAME 32
#define PLAIN_MEMBER_NAME (32 + 16 + 12 + 12)
#define PLAIN_ENUM_NAME (PLAIN_MEMBER_NAME + 12 + 12)
#define PLAIN_PARAM_NAME (PLAIN_ENUM_NAME + 8 + 12)

static void put_u32(__u8 *raw, __u32 off, __u32 value) {
	memcpy(raw + off, &value, sizeof(value));
}

static void patch_int_name(struct btf_header *hdr) {
	put_u32((__u8 *)hdr, PLAIN_INT_NAME, hdr->str_len);
}

static void patch_member_name(struct btf_header *hdr) {
	put_u32((__u8 *)hdr, PLAIN_MEMBER_NAME, hdr->str_len + 7);
}

static void patch_enum_name(struct btf_header *hdr) {
	put_u32((__u8 *)hdr, PLAIN_ENUM_NAME, hdr->str_len);
}

static void patch_param_name(struct btf_header *hdr) {
	put_u32((__u8 *)hdr, PLAIN_PARAM_NAME, hdr->str_len);
}

static void patch_types_past_strings(struct btf_header *hdr) {
	hdr->type_len += 4;
}

static void patch_type_off_unaligned(struct btf_header *hdr) {
	hdr->type_off = 2;
	hdr->type_len -= 2;
}

static void patch_strings_past_end(struct btf_header *hdr) {
	hdr->str_len += 1;
}

static void patch_layout_off_only(struct btf_header *hdr) {
	hdr->layout_off = 4;
}

static void patch_layout_unaligned(struct btf_header *hdr) {
	hdr->layout_off += 2;
	hdr->layout_len -= 4;
}

static void patch_layout_over_types(struct btf_header *hdr) {
	hdr->layout_off -= 4;
}

static void patch_layout_over_strings(struct btf_header *hdr) {
	hdr->layout_len += 4;
}

static void patch_layout_partial(struct btf_header *hdr) {
	hdr->layout_len -= 2;
}

/* A patch case builds with build_plain, with libbpf's kind layout section
 * if add_layout, and rewrites the blob with patch.
 */
struct patch_case {
	const char *name;
	bool add_layout;
	void (*patch)(struct btf_header *hdr);
};

static const struct patch_case patch_cases[] = {
	{"plain", false, NULL},
	{"layout", true, NULL},
	{"int_name_past", false, patch_int_name},
	{"member_name_past", false, patch_member_name},
	{"enum_name_past", false, patch_enum_name},
	{"param_name_past", false, patch_param_name},
	{"types_past_strings", false, patch_types_past_strings},
	{"type_off_unaligned", false, patch_type_off_unaligned},
	{"strings_past_end", false, patch_strings_past_end},
	{"layout_off_only", false, patch_layout_off_only},
	{"layout_unaligned", true, patch_layout_unaligned},
	{"layout_over_types", true, patch_layout_over_types},
	{"layout_over_strings", true, patch_layout_over_strings},
	{"layout_partial", true, patch_layout_partial},
};

/* A layout case builds into a BTF with libbpf's kind layout section, or
 * patches layout_off into the header of one without, and writes the blob
 * big-endian if big.
 */
struct layout_case {
	const char *name;
	int (*build)(struct btf *btf);
	bool add_layout;
	bool big;
	void (*patch)(struct btf_header *hdr);
};

static const struct layout_case layout_cases[] = {
	{"dups", build_dups, true, false, NULL},
	{"dups_big", build_dups, true, true, NULL},
	{"plain", build_plain, true, false, NULL},
	{"plain_big", build_plain, true, true, NULL},
	{"layout_off_only", build_dups, false, false, patch_layout_off_only},
};

/* built_blob builds a BTF with build, sets its byte order and returns a
 * copy of its blob, rewritten by patch when patch is set, or NULL.
 */
static __u8 *built_blob(int (*build)(struct btf *btf), bool add_layout, bool big, void (*patch)(struct btf_header *hdr), __u32 *size) {
	LIBBPF_OPTS(btf_new_opts, opts, .add_layout = add_layout);
	const void *raw;
	struct btf *btf;
	__u8 *blob = NULL;

	btf = btf__new_empty_opts(&opts);
	if (!btf)
		return NULL;
	if (build(btf) == 0 && btf__set_endianness(btf, big ? BTF_BIG_ENDIAN : BTF_LITTLE_ENDIAN) == 0) {
		raw  = btf__raw_data(btf, size);
		blob = raw ? malloc(*size) : NULL;
		if (blob)
			memcpy(blob, raw, *size);
	}
	btf__free(btf);

	if (blob && patch)
		patch((struct btf_header *)blob);
	return blob;
}

/* parsed_json prints the errno of btf__new on blob and libbpf's first
 * warning.
 */
static void parsed_json(struct json *j, const char *name, const __u8 *blob, __u32 size) {
	struct btf *btf;
	long err;

	oracle_warning_reset();
	btf = btf__new(blob, size);
	err = libbpf_get_error(btf);

	json_obj_begin_compact(j, NULL);
	json_str(j, "name", name);
	json_hex(j, "btf", blob, size);
	json_s32(j, "errno", (int32_t)-err);
	json_str(j, "warning", oracle_first_warning());
	json_obj_end(j);

	if (!err)
		btf__free(btf);
}

static int ref_case_json(struct json *j, const struct ref_case *c) {
	struct btf *btf = btf__new_empty();
	const void *raw;
	__u32 size = 0;
	int err;

	if (!btf)
		return -1;
	err = add_ref(btf, c->slot, c->ref);
	raw = err ? NULL : btf__raw_data(btf, &size);
	if (raw)
		parsed_json(j, c->name, raw, size);
	btf__free(btf);
	if (!raw) {
		fprintf(stderr, "ref case %s: build failed\n", c->name);
		return -1;
	}
	return 0;
}

static int patch_case_json(struct json *j, const struct patch_case *c) {
	__u32 size = 0;
	__u8 *blob;

	blob = built_blob(build_plain, c->add_layout, false, c->patch, &size);
	if (!blob) {
		fprintf(stderr, "patch case %s: build failed\n", c->name);
		return -1;
	}
	parsed_json(j, c->name, blob, size);
	free(blob);
	return 0;
}

static void raw_btf_json(struct json *j, const char *key, const struct btf *btf) {
	const void *data;
	__u32 size = 0;

	data = btf__raw_data(btf, &size);
	json_hex(j, key, data, data ? size : 0);
}

/* reencoded_json parses blob, adds a pointer to type 1 and a VAR named
 * added of type 1, and prints the blob btf__raw_data writes; then dedups
 * another parsed copy and prints its blob.
 */
static int reencoded_json(struct json *j, const __u8 *blob, __u32 size) {
	struct btf *btf, *dedup;
	int err = 0;

	btf   = btf__new(blob, size);
	dedup = btf__new(blob, size);
	if (libbpf_get_error(btf) || libbpf_get_error(dedup))
		return -1;

	raw_btf_json(j, "parsed", btf);
	add(&err, btf__add_ptr(btf, 1));
	add(&err, btf__add_var(btf, "added", BTF_VAR_GLOBAL_ALLOCATED, 1));
	if (!err)
		raw_btf_json(j, "added", btf);
	if (!err)
		err = btf__dedup(dedup, NULL);
	if (!err)
		raw_btf_json(j, "deduped", dedup);

	btf__free(btf);
	btf__free(dedup);
	return err;
}

static int layout_case_json(struct json *j, const struct layout_case *c) {
	__u32 size = 0;
	__u8 *blob;
	int err;

	blob = built_blob(c->build, c->add_layout, c->big, c->patch, &size);
	if (!blob) {
		fprintf(stderr, "layout case %s: build failed\n", c->name);
		return -1;
	}

	json_obj_begin(j, NULL);
	json_str(j, "name", c->name);
	json_bool(j, "big_endian", c->big);
	json_hex(j, "btf", blob, size);
	err = reencoded_json(j, blob, size);
	json_obj_end(j);

	free(blob);
	if (err)
		fprintf(stderr, "layout case %s: re-encode failed: %s\n", c->name, strerror(-err));
	return err;
}

int oracle_btf_parse(void) {
	struct oracle_meta meta = {.case_name = "btf-parse", .version = true};
	libbpf_print_fn_t old_print;
	struct json j;
	int ret = 0;
	size_t i;

	old_print = libbpf_set_print(oracle_capture_warning);
	json_init(&j, stdout);
	json_obj_begin(&j, NULL);
	oracle_meta(&j, &meta);

	json_arr_begin(&j, "parse");
	for (i = 0; i < ORACLE_ARRAY_SIZE(ref_cases); i++) {
		if (ref_case_json(&j, &ref_cases[i]) != 0)
			ret = 1;
	}
	for (i = 0; i < ORACLE_ARRAY_SIZE(patch_cases); i++) {
		if (patch_case_json(&j, &patch_cases[i]) != 0)
			ret = 1;
	}
	json_arr_end(&j);

	json_arr_begin(&j, "layout");
	for (i = 0; i < ORACLE_ARRAY_SIZE(layout_cases); i++) {
		if (layout_case_json(&j, &layout_cases[i]) != 0)
			ret = 1;
	}
	json_arr_end(&j);

	json_obj_end(&j);
	fputc('\n', stdout);
	libbpf_set_print(old_print);
	return ret;
}
