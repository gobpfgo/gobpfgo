// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include "oracle.h"

#include "bpf.h"
#include "btf.h"
#include "libbpf.h"

#include <linux/bpf.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TCP_CA_LIST "/proc/sys/net/ipv4/tcp_available_congestion_control"
#define TCP_CA_NAME_MAX 16

/* skip_mods follows modifiers and typedefs from id to the first other type. */
static const struct btf_type *skip_mods(const struct btf *btf, __u32 id, __u32 *res_id) {
	const struct btf_type *t = btf__type_by_id(btf, id);

	while (t && (btf_is_mod(t) || btf_is_typedef(t))) {
		id = t->type;
		t  = btf__type_by_id(btf, id);
	}

	if (res_id)
		*res_id = id;
	return t;
}

/* is_func_ptr reports whether type id of btf is a pointer to a function. */
static bool is_func_ptr(const struct btf *btf, __u32 id) {
	const struct btf_type *t = skip_mods(btf, id, NULL);

	if (!t || !btf_is_ptr(t))
		return false;

	t = skip_mods(btf, t->type, NULL);
	return t && btf_is_func_proto(t);
}

/* essential_len is the length of a type name without its ___flavor suffix. */
static size_t essential_len(const char *name) {
	size_t n = strlen(name);
	int i;

	for (i = (int)n - 5; i >= 0; i--) {
		if (name[i] != '_' && name[i + 1] == '_' && name[i + 2] == '_' && name[i + 3] == '_' && name[i + 4] != '_')
			return (size_t)i + 1;
	}
	return n;
}

/* prog_by_ptr returns the name of the program at ptr, or NULL. */
static const char *prog_by_ptr(struct bpf_object *obj, const void *ptr) {
	struct bpf_program *prog;

	bpf_object__for_each_program(prog, obj) {
		if ((const void *)prog == ptr)
			return bpf_program__name(prog);
	}
	return NULL;
}

/* prog_info reads the kernel info of a loaded program, or returns false. */
static bool prog_info(const struct bpf_program *prog, struct bpf_prog_info *info) {
	__u32 len = sizeof(*info);

	memset(info, 0, sizeof(*info));
	return bpf_program__fd(prog) >= 0 && bpf_prog_get_info_by_fd(bpf_program__fd(prog), info, &len) == 0;
}

/*
 * map_json prints a map after open: its definition and whether the load
 * creates it. For a struct_ops map it adds the program each function
 * pointer member of the local struct points to, and the local value image
 * with those pointers, which are libbpf's struct bpf_program pointers,
 * zeroed.
 */
static void map_json(struct json *j, struct bpf_object *obj, struct bpf_map *map) {
	const struct btf *btf = bpf_object__btf(obj);
	const struct btf_type *t;
	const struct btf_member *m;
	size_t size = 0;
	uint8_t *image;
	const void *data;
	__u32 i;

	json_obj_begin(j, NULL);
	json_str(j, "name", bpf_map__name(map));
	json_u32(j, "type", bpf_map__type(map));
	json_u32(j, "key_size", bpf_map__key_size(map));
	json_u32(j, "value_size", bpf_map__value_size(map));
	json_u32(j, "max_entries", bpf_map__max_entries(map));
	json_u32(j, "map_flags", bpf_map__map_flags(map));
	json_u32(j, "btf_key_type_id", bpf_map__btf_key_type_id(map));
	json_u32(j, "btf_value_type_id", bpf_map__btf_value_type_id(map));
	json_bool(j, "autocreate", bpf_map__autocreate(map));
	json_bool(j, "internal", bpf_map__is_internal(map));

	if (bpf_map__type(map) != BPF_MAP_TYPE_STRUCT_OPS) {
		json_obj_end(j);
		return;
	}

	data  = bpf_map__initial_value(map, &size);
	image = calloc(1, size);
	if (!image) {
		perror("calloc");
		exit(1);
	}
	memcpy(image, data, size);

	t = btf__type_by_id(btf, bpf_map__btf_value_type_id(map));
	json_str(j, "value_type", btf__name_by_offset(btf, t->name_off));
	json_arr_begin(j, "funcs");
	for (i = 0, m = btf_members(t); i < btf_vlen(t); i++, m++) {
		const void *ptr;
		const char *prog;

		if (!is_func_ptr(btf, m->type))
			continue;

		memcpy(&ptr, image + m->offset / 8, sizeof(ptr));
		prog = prog_by_ptr(obj, ptr);
		memset(image + m->offset / 8, 0, sizeof(ptr));
		json_obj_begin_compact(j, NULL);
		json_str(j, "member", btf__name_by_offset(btf, m->name_off));
		json_str(j, "prog", prog ? prog : "");
		json_obj_end(j);
	}
	json_arr_end(j);
	json_hex(j, "image", image, size);
	free(image);
	json_obj_end(j);
}

/* program_json prints a program's type and load settings. */
static void program_json(struct json *j, const struct bpf_program *prog) {
	json_obj_begin_compact(j, NULL);
	json_str(j, "name", bpf_program__name(prog));
	json_str(j, "section", bpf_program__section_name(prog));
	json_u32(j, "type", bpf_program__type(prog));
	json_u32(j, "expected_attach_type", bpf_program__expected_attach_type(prog));
	json_bool(j, "autoload", bpf_program__autoload(prog));
	json_u32(j, "load_strategy", bpf_program__load_strategy(prog));
	json_obj_end(j);
}

/* type_name returns the name of kernel type id, or "" without one. */
static const char *type_name(const struct btf *vmlinux, __u32 id) {
	const struct btf_type *t = id ? btf__type_by_id(vmlinux, id) : NULL;

	return t ? btf__name_by_offset(vmlinux, t->name_off) : "";
}

/* member_name returns the name of member idx of kernel struct id, or "". */
static const char *member_name(const struct btf *vmlinux, __u32 id, __u32 idx) {
	const struct btf_type *t = id ? btf__type_by_id(vmlinux, id) : NULL;

	if (!t || !btf_is_composite(t) || idx >= btf_vlen(t))
		return "";
	return btf__name_by_offset(vmlinux, btf_members(t)[idx].name_off);
}

/*
 * loaded_map_json prints a map after the load: whether it was created, the
 * value size libbpf gives it, and the kernel's view of a created map,
 * including the kernel value type of a struct_ops map, by id and name. A
 * map the load skipped keeps libbpf's placeholder descriptor, which is no
 * BPF map, so a map counts as created when the kernel describes it.
 */
static void loaded_map_json(struct json *j, const struct btf *vmlinux, struct bpf_map *map) {
	struct bpf_map_info info = {};
	__u32 len                = sizeof(info);
	bool created             = bpf_map_get_info_by_fd(bpf_map__fd(map), &info, &len) == 0;

	json_obj_begin_compact(j, NULL);
	json_str(j, "name", bpf_map__name(map));
	json_bool(j, "created", created);
	json_u32(j, "value_size", bpf_map__value_size(map));

	if (created) {
		json_u32(j, "info_type", info.type);
		json_u32(j, "info_key_size", info.key_size);
		json_u32(j, "info_value_size", info.value_size);
		json_u32(j, "info_max_entries", info.max_entries);
		json_u32(j, "info_map_flags", info.map_flags);
		json_u32(j, "info_btf_key_type_id", info.btf_key_type_id);
		json_u32(j, "info_btf_value_type_id", info.btf_value_type_id);
		json_u32(j, "btf_vmlinux_value_type_id", info.btf_vmlinux_value_type_id);
		json_str(j, "vmlinux_value_type", type_name(vmlinux, info.btf_vmlinux_value_type_id));
	}
	json_obj_end(j);
}

/*
 * loaded_program_json prints a program after the load: its settings, and
 * for a loaded program the kernel's attach BTF object and type, with the
 * type's name and the name of the member its expected attach type selects.
 */
static void loaded_program_json(struct json *j, const struct btf *vmlinux, const struct bpf_program *prog) {
	struct bpf_prog_info info;
	bool loaded = prog_info(prog, &info);

	json_obj_begin_compact(j, NULL);
	json_str(j, "name", bpf_program__name(prog));
	json_u32(j, "type", bpf_program__type(prog));
	json_u32(j, "expected_attach_type", bpf_program__expected_attach_type(prog));
	json_bool(j, "autoload", bpf_program__autoload(prog));
	json_u32(j, "load_strategy", bpf_program__load_strategy(prog));
	json_bool(j, "loaded", loaded);

	if (loaded) {
		json_u32(j, "attach_btf_obj_id", info.attach_btf_obj_id);
		json_u32(j, "attach_btf_id", info.attach_btf_id);
		json_str(j, "attach_btf_type", type_name(vmlinux, info.attach_btf_id));
		json_str(j, "attach_member", member_name(vmlinux, info.attach_btf_id, bpf_program__expected_attach_type(prog)));
	}
	json_obj_end(j);
}

/* cc_name copies the name member of a struct_ops map's local image. */
static bool cc_name(struct bpf_object *obj, struct bpf_map *map, char *name) {
	const struct btf *btf    = bpf_object__btf(obj);
	const struct btf_type *t = btf__type_by_id(btf, bpf_map__btf_value_type_id(map));
	const struct btf_member *m;
	const char *data;
	size_t size;
	__u32 i;

	data = bpf_map__initial_value(map, &size);
	for (i = 0, m = btf_members(t); i < btf_vlen(t); i++, m++) {
		if (strcmp(btf__name_by_offset(btf, m->name_off), "name") == 0) {
			memcpy(name, data + m->offset / 8, TCP_CA_NAME_MAX);
			name[TCP_CA_NAME_MAX - 1] = '\0';
			return true;
		}
	}
	return false;
}

/* cc_registered reports whether the kernel lists the congestion control. */
static bool cc_registered(const char *name) {
	char buf[4096], *tok, *save;
	FILE *f = fopen(TCP_CA_LIST, "re");
	size_t n;

	if (!f) {
		perror(TCP_CA_LIST);
		exit(1);
	}
	n = fread(buf, 1, sizeof(buf) - 1, f);
	fclose(f);
	buf[n] = '\0';

	for (tok = strtok_r(buf, " \n", &save); tok; tok = strtok_r(NULL, " \n", &save)) {
		if (strcmp(tok, name) == 0)
			return true;
	}
	return false;
}

/* slot_json prints the program a function pointer slot of the kernel value
 * names: by program id, by descriptor, or the raw value.
 */
static void slot_json(struct json *j, struct bpf_object *obj, const char *member, __u64 value) {
	struct bpf_program *prog;
	struct bpf_prog_info info;

	json_obj_begin_compact(j, NULL);
	json_str(j, "member", member);
	bpf_object__for_each_program(prog, obj) {
		if (prog_info(prog, &info) && info.id == value) {
			json_str(j, "prog", bpf_program__name(prog));
			json_str(j, "as", "id");
			json_obj_end(j);
			return;
		}

		if (bpf_program__fd(prog) >= 0 && (__u64)bpf_program__fd(prog) == value) {
			json_str(j, "prog", bpf_program__name(prog));
			json_str(j, "as", "fd");
			json_obj_end(j);
			return;
		}
	}
	json_u64(j, "raw", value);
	json_obj_end(j);
}

/*
 * value_json prints the value the kernel returns for a registered
 * struct_ops map: the function pointer slots of the kernel struct, and the
 * value with the common header before the struct and those slots zeroed,
 * since they carry the state, a reference count and program ids.
 */
static void value_json(struct json *j, const struct btf *vmlinux, struct bpf_object *obj, struct bpf_map *map) {
	const struct btf *btf = bpf_object__btf(obj);
	const struct btf_type *local, *vtype, *kern;
	const struct btf_member *m, *data = NULL;
	struct bpf_map_info info = {};
	__u32 len = sizeof(info), zero = 0, kern_id, data_off, off;
	const char *tname;
	char name[256];
	uint8_t *value;
	__u32 i;

	if (bpf_map_get_info_by_fd(bpf_map__fd(map), &info, &len) != 0)
		return;

	local = btf__type_by_id(btf, bpf_map__btf_value_type_id(map));
	tname = btf__name_by_offset(btf, local->name_off);
	snprintf(name, sizeof(name), "%.*s", (int)essential_len(tname), tname);
	kern_id = btf__find_by_name_kind(vmlinux, name, BTF_KIND_STRUCT);
	vtype   = btf__type_by_id(vmlinux, info.btf_vmlinux_value_type_id);
	for (i = 0, m = btf_members(vtype); i < btf_vlen(vtype); i++, m++) {
		if (m->type == kern_id)
			data = m;
	}

	value = calloc(1, info.value_size);
	if (!value || !data || bpf_map_lookup_elem(bpf_map__fd(map), &zero, value) != 0) {
		free(value);
		json_s32(j, "lookup_errno", errno);
		return;
	}

	data_off = data->offset / 8;
	memset(value, 0, data_off);
	kern = btf__type_by_id(vmlinux, kern_id);
	json_arr_begin(j, "slots");
	for (i = 0, m = btf_members(kern); i < btf_vlen(kern); i++, m++) {
		__u64 slot;

		if (!is_func_ptr(vmlinux, m->type))
			continue;

		off = data_off + m->offset / 8;
		memcpy(&slot, value + off, sizeof(slot));
		memset(value + off, 0, sizeof(slot));
		if (slot)
			slot_json(j, obj, btf__name_by_offset(vmlinux, m->name_off), slot);
	}
	json_arr_end(j);
	json_hex(j, "value", value, info.value_size);
	free(value);
}

/*
 * attach_json attaches a struct_ops map, or prints the errno of the attach
 * when libbpf refuses it, as for a map the load did not create. After an
 * attach it prints whether the result is a BPF link or the map itself,
 * whether the kernel lists the congestion control the map names and the
 * kernel's value, then destroys the link and prints whether the kernel
 * still lists it.
 */
static void attach_json(struct json *j, const struct btf *vmlinux, struct bpf_object *obj, struct bpf_map *map) {
	char name[TCP_CA_NAME_MAX];
	bool has_name = cc_name(obj, map, name);
	struct bpf_link *link;

	json_obj_begin(j, NULL);
	json_str(j, "map", bpf_map__name(map));
	link = bpf_map__attach_struct_ops(map);
	if (!link) {
		json_s32(j, "errno", errno);
		json_obj_end(j);
		return;
	}

	json_s32(j, "errno", 0);
	json_bool(j, "real_link", bpf_link__fd(link) != bpf_map__fd(map));
	if (has_name) {
		json_str(j, "cc_name", name);
		json_bool(j, "registered", cc_registered(name));
	}
	value_json(j, vmlinux, obj, map);
	json_s32(j, "destroy_errno", -bpf_link__destroy(link));
	if (has_name)
		json_bool(j, "registered_after_destroy", cc_registered(name));
	json_obj_end(j);
}

/* loaded_json prints the maps and programs after a load, then attaches every
 * struct_ops map in turn.
 */
static void loaded_json(struct json *j, struct bpf_object *obj) {
	struct btf *vmlinux = btf__load_vmlinux_btf();
	struct bpf_program *prog;
	struct bpf_map *map;

	if (!vmlinux) {
		fprintf(stderr, "vmlinux BTF: %s\n", strerror(errno));
		exit(1);
	}

	json_arr_begin(j, "loaded_maps");
	bpf_object__for_each_map(map, obj) loaded_map_json(j, vmlinux, map);
	json_arr_end(j);

	json_arr_begin(j, "loaded_programs");
	bpf_object__for_each_program(prog, obj) loaded_program_json(j, vmlinux, prog);
	json_arr_end(j);

	json_arr_begin(j, "attach");
	bpf_object__for_each_map(map, obj) {
		if (bpf_map__type(map) == BPF_MAP_TYPE_STRUCT_OPS)
			attach_json(j, vmlinux, obj, map);
	}
	json_arr_end(j);
	btf__free(vmlinux);
}

/*
 * oracle_struct_ops prints what libbpf makes of a struct_ops object: the
 * maps and programs after open, or the open errno; the load errno; and
 * after a successful load the maps, the programs and the attach of every
 * struct_ops map. The load and attach need root, and the attach registers
 * each congestion control for a moment.
 */
int oracle_struct_ops(const char *path) {
	struct oracle_meta meta = {.case_name = "struct-ops", .commit = true};
	struct bpf_program *prog;
	struct bpf_object *obj;
	struct bpf_map *map;
	struct json j;
	long err;
	int ret;

	obj = bpf_object__open_file(path, NULL);
	err = libbpf_get_error(obj);
	json_init(&j, stdout);
	json_obj_begin(&j, NULL);
	oracle_meta(&j, &meta);
	json_str(&j, "object", oracle_basename(path));

	if (err) {
		json_s32(&j, "open_errno", (int32_t)-err);
		json_obj_end(&j);
		fputc('\n', stdout);
		return 0;
	}

	json_arr_begin(&j, "maps");
	bpf_object__for_each_map(map, obj) map_json(&j, obj, map);
	json_arr_end(&j);

	json_arr_begin(&j, "programs");
	bpf_object__for_each_program(prog, obj) program_json(&j, prog);
	json_arr_end(&j);

	ret = bpf_object__load(obj);
	json_s32(&j, "load_errno", -ret);
	if (ret == 0)
		loaded_json(&j, obj);

	json_obj_end(&j);
	fputc('\n', stdout);
	bpf_object__close(obj);
	return 0;
}
