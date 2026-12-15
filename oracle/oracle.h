// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#ifndef ORACLE_H
#define ORACLE_H

#include "json.h"

#include "libbpf.h"

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ORACLE_LIBBPF_COMMIT "cd87fc1534600d92aaaad4b8bc086d0b3b2da4f5"
#define ORACLE_ARRAY_SIZE(x) (sizeof(x) / sizeof((x)[0]))
#define ORACLE_OFFSETOFEND(type, field) (offsetof(type, field) + sizeof(((type *)0)->field))

struct oracle_meta {
	const char *case_name;
	bool commit;
	bool version;
};

struct oracle_field {
	const char *name;
	size_t offset;
	size_t size;
};

int oracle_layout(void);
int oracle_attr(void);
int oracle_open(const char *path);
int oracle_load(const char *path);
int oracle_attach(const char *path);
int oracle_dump(const char *path);
int oracle_dump_decl(const char *path);
int oracle_dump_decl_strip(const char *path);
int oracle_dump_data(const char *path);
int oracle_dump_tags_btf(void);
int oracle_ringbuf(const char *path);
int oracle_perfbuf(const char *path);
int oracle_probe(void);
int oracle_linker(const char *const *paths, int count);
int oracle_linker_kconfig(const char *kconfig, const char *const *paths, int count);
int oracle_dedup(const char *const *paths, int count);
int oracle_dedup_concat(const char *const *paths, int count);
int oracle_core(const char *path);
int oracle_core_reloc(const char *path, const char *target_path);
int oracle_core_match(const char *path, const char *target_path);
int oracle_linfo(void);
int oracle_zip(void);
int oracle_usdt(const char *path);
int oracle_kconfig(const char *path);
int oracle_subprog(const char *const *paths, int count);
int oracle_sanitize(const char *const *paths, int count);
int oracle_sec(const char *path);
int oracle_struct_ops(const char *path);
int oracle_placeholder(const char *path);
int oracle_btf_custom(const char *dir);
int oracle_arena(const char *dir);
int oracle_user_ringbuf(const char *path);
int oracle_btf_parse(void);
int oracle_map_in_map(const char *dir);
int oracle_live_data(const char *dir);
int oracle_map_attrs(const char *dir);
int oracle_prepare(const char *dir);
int oracle_clone(const char *dir);
int oracle_map_calls(const char *dir);
int oracle_struct_ops_attach(const char *dir);
int oracle_prog_handlers(const char *dir);

void oracle_meta(struct json *j, const struct oracle_meta *meta);
void oracle_field_block(struct json *j, const char *name, const struct oracle_field *fields, size_t count, size_t size);
const char *oracle_basename(const char *path);
int oracle_link_objects(const char *const *inputs, int count, const char *output);
int oracle_kconfig_resolve(struct json *j, const char *path, const char *kconfig);
int oracle_capture_warning(enum libbpf_print_level level, const char *format, va_list args);
void oracle_warning_reset(void);
const char *oracle_first_warning(void);
size_t oracle_placeholder_count(void);
const char *oracle_fd_kind(int fd);

#endif
