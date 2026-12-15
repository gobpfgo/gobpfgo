// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#include "oracle.h"

#include <stdio.h>
#include <string.h>

static void usage(const char *prog) {
	fprintf(stderr, "usage: %s layout|attr|open <object>|load <object>|attach <dir>|dump <object>|dump-decl <object>|dump-decl-strip <object>|dump-data <object>|dump-tags-btf|ringbuf <object>|perfbuf <object>|probe|linker <object>...|linker-kconfig <config> <object>...|dedup <object>...|dedup-concat <object> <object>...|core <object>|core-reloc <object> <target>|core-match <object> <target>|linfo|zip|usdt <binary>|kconfig <object>|subprog <object>...|sanitize <object>...|sec <object>|struct-ops <object>|placeholder <object>|btf-custom <dir>|arena <dir>|user-ringbuf <object>|btf-parse|map-in-map <dir>|live-data <dir>|map-attrs <dir>|prepare <dir>|clone <dir>|map-calls <dir>|struct-ops-attach <dir>|prog-handlers <dir>\n", prog);
}

int main(int argc, char **argv) {
	if (argc < 2) {
		usage(argv[0]);
		return 2;
	}

	if (strcmp(argv[1], "layout") == 0 && argc == 2)
		return oracle_layout();
	if (strcmp(argv[1], "attr") == 0 && argc == 2)
		return oracle_attr();
	if (strcmp(argv[1], "open") == 0 && argc == 3)
		return oracle_open(argv[2]);
	if (strcmp(argv[1], "load") == 0 && argc == 3)
		return oracle_load(argv[2]);
	if (strcmp(argv[1], "attach") == 0 && argc == 3)
		return oracle_attach(argv[2]);
	if (strcmp(argv[1], "dump") == 0 && argc == 3)
		return oracle_dump(argv[2]);
	if (strcmp(argv[1], "dump-decl") == 0 && argc == 3)
		return oracle_dump_decl(argv[2]);
	if (strcmp(argv[1], "dump-decl-strip") == 0 && argc == 3)
		return oracle_dump_decl_strip(argv[2]);
	if (strcmp(argv[1], "dump-data") == 0 && argc == 3)
		return oracle_dump_data(argv[2]);
	if (strcmp(argv[1], "dump-tags-btf") == 0 && argc == 2)
		return oracle_dump_tags_btf();
	if (strcmp(argv[1], "ringbuf") == 0 && argc == 3)
		return oracle_ringbuf(argv[2]);
	if (strcmp(argv[1], "perfbuf") == 0 && argc == 3)
		return oracle_perfbuf(argv[2]);
	if (strcmp(argv[1], "probe") == 0 && argc == 2)
		return oracle_probe();
	if (strcmp(argv[1], "linker") == 0 && argc >= 3)
		return oracle_linker((const char *const *)&argv[2], argc - 2);
	if (strcmp(argv[1], "linker-kconfig") == 0 && argc >= 4)
		return oracle_linker_kconfig(argv[2], (const char *const *)&argv[3], argc - 3);
	if (strcmp(argv[1], "dedup") == 0 && argc >= 2)
		return oracle_dedup((const char *const *)&argv[2], argc - 2);
	if (strcmp(argv[1], "dedup-concat") == 0 && argc >= 4)
		return oracle_dedup_concat((const char *const *)&argv[2], argc - 2);
	if (strcmp(argv[1], "core") == 0 && argc == 3)
		return oracle_core(argv[2]);
	if (strcmp(argv[1], "core-reloc") == 0 && argc == 4)
		return oracle_core_reloc(argv[2], argv[3]);
	if (strcmp(argv[1], "core-match") == 0 && argc == 4)
		return oracle_core_match(argv[2], argv[3]);
	if (strcmp(argv[1], "linfo") == 0 && argc == 2)
		return oracle_linfo();
	if (strcmp(argv[1], "zip") == 0 && argc == 2)
		return oracle_zip();
	if (strcmp(argv[1], "usdt") == 0 && argc == 3)
		return oracle_usdt(argv[2]);
	if (strcmp(argv[1], "kconfig") == 0 && argc == 3)
		return oracle_kconfig(argv[2]);
	if (strcmp(argv[1], "subprog") == 0 && argc >= 3)
		return oracle_subprog((const char *const *)&argv[2], argc - 2);
	if (strcmp(argv[1], "sanitize") == 0 && argc >= 3)
		return oracle_sanitize((const char *const *)&argv[2], argc - 2);
	if (strcmp(argv[1], "sec") == 0 && argc == 3)
		return oracle_sec(argv[2]);
	if (strcmp(argv[1], "struct-ops") == 0 && argc == 3)
		return oracle_struct_ops(argv[2]);
	if (strcmp(argv[1], "placeholder") == 0 && argc == 3)
		return oracle_placeholder(argv[2]);
	if (strcmp(argv[1], "btf-custom") == 0 && argc == 3)
		return oracle_btf_custom(argv[2]);
	if (strcmp(argv[1], "arena") == 0 && argc == 3)
		return oracle_arena(argv[2]);
	if (strcmp(argv[1], "user-ringbuf") == 0 && argc == 3)
		return oracle_user_ringbuf(argv[2]);
	if (strcmp(argv[1], "btf-parse") == 0 && argc == 2)
		return oracle_btf_parse();
	if (strcmp(argv[1], "map-in-map") == 0 && argc == 3)
		return oracle_map_in_map(argv[2]);
	if (strcmp(argv[1], "live-data") == 0 && argc == 3)
		return oracle_live_data(argv[2]);
	if (strcmp(argv[1], "map-attrs") == 0 && argc == 3)
		return oracle_map_attrs(argv[2]);
	if (strcmp(argv[1], "prepare") == 0 && argc == 3)
		return oracle_prepare(argv[2]);
	if (strcmp(argv[1], "clone") == 0 && argc == 3)
		return oracle_clone(argv[2]);
	if (strcmp(argv[1], "map-calls") == 0 && argc == 3)
		return oracle_map_calls(argv[2]);
	if (strcmp(argv[1], "prog-handlers") == 0 && argc == 3)
		return oracle_prog_handlers(argv[2]);
	if (strcmp(argv[1], "struct-ops-attach") == 0 && argc == 3)
		return oracle_struct_ops_attach(argv[2]);

	usage(argv[0]);
	return 2;
}
