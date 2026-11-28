// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include "oracle.h"

#include "libbpf.h"

#include <linux/bpf.h>

#include <stdio.h>
#include <string.h>

/*
 * program_json prints what the section definition gave a program at open:
 * its section, program type, expected attach type, whether its flags carry
 * BPF_F_SLEEPABLE and the flags themselves, which also carry
 * BPF_F_XDP_HAS_FRAGS. A section without a definition leaves the type,
 * attach type and flags 0.
 */
static void program_json(struct json *j, const struct bpf_program *prog) {
	json_obj_begin_compact(j, NULL);
	json_str(j, "name", bpf_program__name(prog));
	json_str(j, "section", bpf_program__section_name(prog));
	json_u32(j, "type", (uint32_t)bpf_program__type(prog));
	json_u32(j, "expected_attach_type", (uint32_t)bpf_program__expected_attach_type(prog));
	json_bool(j, "sleepable", bpf_program__flags(prog) & BPF_F_SLEEPABLE);
	json_u32(j, "flags", bpf_program__flags(prog));
	json_obj_end(j);
}

int oracle_sec(const char *path) {
	struct oracle_meta meta = {.case_name = "sec", .commit = true};
	struct bpf_program *prog;
	struct bpf_object *obj;
	struct json j;
	long err;

	obj = bpf_object__open_file(path, NULL);
	err = libbpf_get_error(obj);
	if (err) {
		fprintf(stderr, "open %s: %s\n", path, strerror((int)-err));
		return 1;
	}

	json_init(&j, stdout);
	json_obj_begin(&j, NULL);
	oracle_meta(&j, &meta);
	json_str(&j, "object", oracle_basename(path));

	json_arr_begin(&j, "programs");
	for (prog = bpf_object__next_program(obj, NULL); prog; prog = bpf_object__next_program(obj, prog))
		program_json(&j, prog);
	json_arr_end(&j);

	json_obj_end(&j);
	fputc('\n', stdout);

	bpf_object__close(obj);
	return 0;
}
