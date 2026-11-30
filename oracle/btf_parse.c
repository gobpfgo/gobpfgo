// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include "oracle.h"

#include "btf.h"
#include "libbpf.h"

#include <linux/btf.h>

#include <byteswap.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * The btf-parse scenario builds BTF blobs with libbpf's btf__add_* calls,
 * which take any type ID a BTF can hold, patches some of their headers and
 * name offsets, and prints what btf__new, which ends with btf_sanity_check,
 * makes of each: the errno and libbpf's first warning. It also writes by
 * hand blobs with a type of kind 0 or of a kind past BTF_KIND_MAX, which
 * libbpf sizes from the kind layout section. For blobs with a kind layout
 * section, in both byte orders, it also prints the bytes btf__raw_data
 * gives after btf__new, after btf__add_ptr and btf__add_var, which make
 * libbpf re-encode the parsed BTF, and after btf__dedup of another parsed
 * copy, or the errno btf__dedup fails with.
 */

/* info_word is the info word of a type, as libbpf_internal.h's
 * BTF_INFO_ENC builds it: the kind flag in bit 31, the kind in bits 24 to
 * 30 and the vlen in bits 0 to 23.
 */
static __u32 info_word(__u32 kind, bool kflag, __u32 vlen) {
	return (__u32)kflag << 31 | (kind & 0x7f) << 24 | (vlen & 0xffffff);
}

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
 * parameter, a prototype's return type, a DATASEC variable, a LOC_PROTO's
 * second parameter, or the FUNC or LOC_PROTO of a LOCSEC location.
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
	REF_LOC_PROTO,
	REF_LOCSEC_FUNC,
	REF_LOCSEC_PROTO,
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
	case REF_LOC_PROTO:
		add(&err, btf__add_loc_param(btf, 8, BTF_LOC_PARAM_REG));
		add(&err, btf__add_loc_param_value(btf, 5));
		add(&err, btf__add_loc_proto(btf));
		add(&err, btf__add_loc_proto_param(btf, 2));
		add(&err, btf__add_loc_proto_param(btf, ref));
		break;
	case REF_LOCSEC_FUNC:
	case REF_LOCSEC_PROTO:
		/* A LOC_PARAM, a LOC_PROTO of it, a prototype, the FUNC f of
		 * it, type 5, and a LOCSEC with one location.
		 */
		add(&err, btf__add_loc_param(btf, 8, BTF_LOC_PARAM_REG));
		add(&err, btf__add_loc_param_value(btf, 5));
		add(&err, btf__add_loc_proto(btf));
		add(&err, btf__add_loc_proto_param(btf, 2));
		add(&err, btf__add_func_proto(btf, 1));
		add(&err, btf__add_func(btf, "f", BTF_FUNC_GLOBAL, 4));
		add(&err, btf__add_locsec(btf, "inline.text"));
		add(&err, btf__add_locsec_loc(btf, slot == REF_LOCSEC_FUNC ? ref : 5, slot == REF_LOCSEC_PROTO ? ref : 3, 0x10));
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
	{"loc_proto_void", REF_LOC_PROTO, 0},
	{"loc_proto_past", REF_LOC_PROTO, 99},
	{"locsec", REF_LOCSEC_FUNC, 5},
	{"locsec_func_past", REF_LOCSEC_FUNC, 99},
	{"locsec_proto_past", REF_LOCSEC_PROTO, 99},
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

/* build_loc adds an int, LOC_PARAMs of which the second is the first
 * again, LOC_PROTOs of which the second is the first once the LOC_PARAMs
 * merge, a FUNC and two equal LOCSECs, so the dedup merges LOC_PARAMs and
 * LOC_PROTOs, keeps both LOCSECs and rewrites their type IDs.
 */
static int build_loc(struct btf *btf) {
	int err = 0;
	int i;

	add(&err, btf__add_int(btf, "int", 4, BTF_INT_SIGNED));
	for (i = 0; i < 3; i++) {
		add(&err, btf__add_loc_param(btf, 8, BTF_LOC_PARAM_REG | (i == 2 ? BTF_LOC_PARAM_DEREF : 0)));
		add(&err, btf__add_loc_param_value(btf, 5));
		add(&err, btf__add_loc_param_value(btf, (__u32)-8));
	}
	for (i = 0; i < 2; i++) {
		add(&err, btf__add_loc_proto(btf));
		add(&err, btf__add_loc_proto_param(btf, 2 + i));
		add(&err, btf__add_loc_proto_param(btf, 0));
		add(&err, btf__add_loc_proto_param(btf, 4));
	}
	add(&err, btf__add_func_proto(btf, 1));
	add(&err, btf__add_func(btf, "f", BTF_FUNC_GLOBAL, 7));
	for (i = 0; i < 2; i++) {
		add(&err, btf__add_locsec(btf, "inline.text"));
		add(&err, btf__add_locsec_loc(btf, 8, 5, 0x10));
		add(&err, btf__add_locsec_loc(btf, 8, 6, 0x20));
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

static void patch_str_unterminated(struct btf_header *hdr) {
	hdr->str_len -= 1;
}

static void patch_str_first(struct btf_header *hdr) {
	((__u8 *)hdr)[hdr->hdr_len + hdr->str_off] = 'x';
}

static void patch_str_empty(struct btf_header *hdr) {
	hdr->str_len = 0;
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
	{"str_unterminated", false, patch_str_unterminated},
	{"str_first", false, patch_str_first},
	{"str_empty", false, patch_str_empty},
	{"layout_off_only", false, patch_layout_off_only},
	{"layout_unaligned", true, patch_layout_unaligned},
	{"layout_over_types", true, patch_layout_over_types},
	{"layout_over_strings", true, patch_layout_over_strings},
	{"layout_partial", true, patch_layout_partial},
};

/* An unknown case writes by hand a blob with a 32-byte header: the int
 * that is type 1, then type 2 of kind, named at name_off, with vlen and
 * the kind flag if kflag and payload_words words after its header, a kind
 * layout section of layout_cnt entries, none if 0, all zero but for the
 * entry of kind, if there is one, which is info_sz and elem_sz, and the
 * strings "int" and "x". It is in the host's byte order, or byte-swapped
 * when big. libbpf sizes type 2 from the layout section, as its
 * btf_type_size has no case for kind 0 or a kind past BTF_KIND_MAX.
 */
struct unknown_case {
	const char *name;
	__u32 kind;
	__u32 vlen;
	bool kflag;
	__u32 name_off;
	__u32 payload_words;
	__u32 layout_cnt;
	__u8 info_sz;
	__u8 elem_sz;
	bool big;
};

static const struct unknown_case unknown_cases[] = {
	{"unknown_kind", 23, 2, false, 5, 3, 24, 4, 4, false},
	{"unknown_kind_big", 23, 2, false, 5, 3, 24, 4, 4, true},
	{"unknown_kind_no_layout", 23, 2, false, 5, 3, 0, 4, 4, false},
	{"unknown_kind_no_entry", 23, 2, false, 5, 3, 23, 4, 4, false},
	{"unknown_kind_info_sz", 23, 0, false, 5, 1, 24, 2, 0, false},
	{"unknown_kind_elem_sz", 23, 1, false, 5, 2, 24, 0, 6, false},
	{"unknown_kind_name_past", 23, 2, false, 99, 3, 24, 4, 4, false},
	{"unknown_kind_wide", 100, 70000, true, 5, 1, 101, 4, 0, false},
	{"void_record", 0, 0, false, 0, 0, 0, 0, 0, false},
	{"void_record_layout", 0, 0, false, 0, 0, 1, 0, 0, false},
	{"void_record_payload", 0, 0, false, 0, 1, 1, 4, 0, false},
};

/* unknown_blob writes the blob of c and returns it, or NULL. */
static __u8 *unknown_blob(const struct unknown_case *c, __u32 *size) {
	static const char strs[] = "\0int\0x";
	__u32 type_words         = 4 + 3 + c->payload_words;
	__u32 type_len = type_words * 4, layout_len = c->layout_cnt * sizeof(struct btf_layout);
	struct btf_header hdr = {
		.magic      = BTF_MAGIC,
		.version    = BTF_VERSION,
		.hdr_len    = sizeof(hdr),
		.type_len   = type_len,
		.str_off    = type_len + layout_len,
		.str_len    = sizeof(strs),
		.layout_off = c->layout_cnt ? type_len : 0,
		.layout_len = layout_len,
	};
	struct btf_layout *layout;
	__u32 *types, i;
	__u8 *blob;

	*size = sizeof(hdr) + type_len + layout_len + sizeof(strs);
	blob  = calloc(1, *size);
	if (!blob)
		return NULL;
	types  = (__u32 *)(blob + sizeof(hdr));
	layout = (struct btf_layout *)(blob + sizeof(hdr) + type_len);

	types[0] = 1;
	types[1] = info_word(BTF_KIND_INT, false, 0);
	types[2] = 4;
	types[3] = BTF_INT_SIGNED << 24 | 32;
	types[4] = c->name_off;
	types[5] = info_word(c->kind, c->kflag, c->vlen);
	types[6] = 1;
	for (i = 0; i < c->payload_words; i++)
		types[7 + i] = i + 1;
	if (c->kind < c->layout_cnt) {
		layout[c->kind].info_sz = c->info_sz;
		layout[c->kind].elem_sz = c->elem_sz;
	}
	memcpy(blob + sizeof(hdr) + type_len + layout_len, strs, sizeof(strs));

	if (c->big != (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)) {
		hdr.magic      = bswap_16(hdr.magic);
		hdr.hdr_len    = bswap_32(hdr.hdr_len);
		hdr.type_off   = bswap_32(hdr.type_off);
		hdr.type_len   = bswap_32(hdr.type_len);
		hdr.str_off    = bswap_32(hdr.str_off);
		hdr.str_len    = bswap_32(hdr.str_len);
		hdr.layout_off = bswap_32(hdr.layout_off);
		hdr.layout_len = bswap_32(hdr.layout_len);
		for (i = 0; i < type_words; i++)
			types[i] = bswap_32(types[i]);
	}
	memcpy(blob, &hdr, sizeof(hdr));
	return blob;
}

/* A layout case builds into a BTF with libbpf's kind layout section, or
 * patches layout_off into the header of one without, and writes the blob
 * big-endian if big; or it writes the blob of an unknown case.
 */
struct layout_case {
	const char *name;
	int (*build)(struct btf *btf);
	bool add_layout;
	bool big;
	void (*patch)(struct btf_header *hdr);
	const struct unknown_case *unknown;
};

static const struct layout_case layout_cases[] = {
	{"dups", build_dups, true, false, NULL, NULL},
	{"dups_big", build_dups, true, true, NULL, NULL},
	{"plain", build_plain, true, false, NULL, NULL},
	{"plain_big", build_plain, true, true, NULL, NULL},
	{"layout_off_only", build_dups, false, false, patch_layout_off_only, NULL},
	{"loc", build_loc, true, false, NULL, NULL},
	{"loc_big", build_loc, true, true, NULL, NULL},
	{"unknown_kind", NULL, true, false, NULL, &unknown_cases[0]},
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

static int unknown_case_json(struct json *j, const struct unknown_case *c) {
	__u32 size = 0;
	__u8 *blob;

	blob = unknown_blob(c, &size);
	if (!blob) {
		fprintf(stderr, "unknown case %s: build failed\n", c->name);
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
 * another parsed copy and prints the errno of btf__dedup and, when it
 * succeeds, the blob.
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
	if (!err) {
		int dedup_err = btf__dedup(dedup, NULL);

		json_s32(j, "dedup_errno", -dedup_err);
		if (!dedup_err)
			raw_btf_json(j, "deduped", dedup);
	}

	btf__free(btf);
	btf__free(dedup);
	return err;
}

static int layout_case_json(struct json *j, const struct layout_case *c) {
	__u32 size = 0;
	__u8 *blob;
	int err;

	if (c->unknown)
		blob = unknown_blob(c->unknown, &size);
	else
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
	for (i = 0; i < ORACLE_ARRAY_SIZE(unknown_cases); i++) {
		if (unknown_case_json(&j, &unknown_cases[i]) != 0)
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
