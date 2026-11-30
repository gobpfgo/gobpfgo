// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include "oracle.h"

#include "libbpf.h"

#include <linux/bpf.h>

#include <errno.h>
#include <stdio.h>

/*
 * unloaded_attach_errno returns the errno of bpf_program__attach on the
 * unloaded prog: EOPNOTSUPP when its section has no definition or the
 * definition no attach function, which libbpf checks first, and EINVAL
 * otherwise, for the missing descriptor. No link can come back.
 */
static int32_t unloaded_attach_errno(const struct bpf_program *prog) {
	struct bpf_link *link = bpf_program__attach(prog);

	if (link) {
		bpf_link__destroy(link);
		return 0;
	}
	return errno;
}

/*
 * program_json prints what the section definition gave a program at open:
 * its section, with a leading '?' or '!' stripped, program type, expected
 * attach type, whether its flags carry BPF_F_SLEEPABLE and the flags
 * themselves, which also carry BPF_F_XDP_HAS_FRAGS, and what the prefix
 * gave it: autoload and the load strategy. A section without a definition
 * leaves the type, attach type and flags 0. It also prints the errno of an
 * automatic attach of the unloaded program.
 */
static void program_json(struct json *j, const struct bpf_program *prog) {
	json_obj_begin_compact(j, NULL);
	json_str(j, "name", bpf_program__name(prog));
	json_str(j, "section", bpf_program__section_name(prog));
	json_u32(j, "type", (uint32_t)bpf_program__type(prog));
	json_u32(j, "expected_attach_type", (uint32_t)bpf_program__expected_attach_type(prog));
	json_bool(j, "sleepable", bpf_program__flags(prog) & BPF_F_SLEEPABLE);
	json_u32(j, "flags", bpf_program__flags(prog));
	json_bool(j, "autoload", bpf_program__autoload(prog));
	json_u32(j, "load_strategy", (uint32_t)bpf_program__load_strategy(prog));
	json_s32(j, "unloaded_attach_errno", unloaded_attach_errno(prog));
	json_obj_end(j);
}

/*
 * oracle_sec prints every program of the object in libbpf's order, or, when
 * libbpf refuses to open the object, the errno of the open and no programs.
 */
int oracle_sec(const char *path) {
	struct oracle_meta meta = {.case_name = "sec", .commit = true};
	struct bpf_program *prog;
	struct bpf_object *obj;
	struct json j;
	long err;

	obj = bpf_object__open_file(path, NULL);
	err = libbpf_get_error(obj);
	json_init(&j, stdout);
	json_obj_begin(&j, NULL);
	oracle_meta(&j, &meta);
	json_str(&j, "object", oracle_basename(path));

	if (err) {
		json_s32(&j, "open_errno", (int32_t)-err);
	} else {
		json_arr_begin(&j, "programs");
		for (prog = bpf_object__next_program(obj, NULL); prog; prog = bpf_object__next_program(obj, prog))
			program_json(&j, prog);
		json_arr_end(&j);
		bpf_object__close(obj);
	}

	json_obj_end(&j);
	fputc('\n', stdout);
	return 0;
}
