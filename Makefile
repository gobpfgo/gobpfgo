# SPDX-License-Identifier: LGPL-2.1-only

CLANG_FORMAT ?= clang-format

# The pinned libbpf source tree the C-side builds use. The Go module build
# never needs it; make deps fetches it into third_party/libbpf, which
# .gitignore keeps out of git, and the Makefiles that compile C use it by
# default. Keep the commit in sync with NOTICE.
LIBBPF_COMMIT ?= 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
LIBBPF_DIR ?= third_party/libbpf

C_SRCS := bench/bench.c oracle/main.c oracle/json.c oracle/oracle.c oracle/layout.c \
	oracle/attr.c oracle/open.c oracle/load.c oracle/attach.c oracle/dump.c oracle/dump_data.c \
	oracle/ringbuf.c oracle/perfbuf.c oracle/probe.c oracle/linker.c \
	oracle/dedup.c oracle/core.c oracle/linfo.c oracle/zip.c oracle/usdt.c \
	oracle/usdt_notes.c oracle/kconfig.c oracle/subprog.c oracle/sanitize.c \
	oracle/sec.c oracle/struct_ops.c oracle/placeholder.c oracle/btf_custom.c \
	oracle/arena.c oracle/user_ringbuf.c oracle/btf_parse.c oracle/map_in_map.c \
	oracle/live_data.c oracle/map_attrs.c oracle/prepare.c oracle/clone.c \
	oracle/map_calls.c oracle/struct_ops_attach.c oracle/prog_handlers.c \
	oracle/transcript.c \
	testdata/progs/kprobe.bpf.c testdata/progs/core.bpf.c \
	testdata/progs/core_kernel.bpf.c testdata/progs/core_missing.bpf.c \
	testdata/progs/core_module.bpf.c testdata/progs/core_module_target.bpf.c \
	testdata/progs/core_target.c testdata/progs/tracepoint.bpf.c \
	testdata/progs/tracepoint_alt.bpf.c testdata/progs/uprobe.bpf.c \
	testdata/progs/fentry.bpf.c \
	testdata/progs/raw_tp.bpf.c testdata/progs/cookie.bpf.c \
	testdata/progs/kprobe_multi.bpf.c testdata/progs/lsm.bpf.c \
	testdata/progs/dump.bpf.c testdata/progs/ringbuf.bpf.c \
	testdata/progs/perfbuf.bpf.c testdata/progs/link_a.bpf.c \
	testdata/progs/link_b.bpf.c testdata/progs/link_text_a.bpf.c \
	testdata/progs/link_text_b.bpf.c testdata/progs/global_data.bpf.c \
	testdata/progs/kconfig.bpf.c testdata/progs/kconfig_types.bpf.c \
	testdata/progs/usdt_target.c testdata/progs/usdt_attach.bpf.c \
	testdata/progs/usdt_loop_target.c testdata/progs/usdt_sema_target.c \
	testdata/progs/subprog.bpf.c \
	testdata/progs/subprog_callback.bpf.c testdata/progs/link_extern_a.bpf.c \
	testdata/progs/link_extern_b.bpf.c testdata/progs/link_extern_weak.bpf.c \
	testdata/progs/link_kconfig.bpf.c testdata/progs/link_ksyms.bpf.c \
	testdata/progs/link_ksyms_addr.bpf.c testdata/progs/link_ksyms_weak.bpf.c \
	testdata/progs/link_map_extern.bpf.c testdata/progs/link_map_def.bpf.c \
	testdata/progs/subprog_hidden.bpf.c testdata/progs/subprog_arg_ctx.bpf.c \
	testdata/progs/sanitize_type_tag.bpf.c testdata/progs/sanitize_enum64.bpf.c \
	testdata/progs/sanitize_float.bpf.c testdata/progs/percpu.bpf.c \
	testdata/progs/percpu_unused.bpf.c testdata/progs/callx.bpf.c \
	testdata/progs/exception_cb.bpf.c testdata/progs/exception_cb_direct.bpf.c \
	testdata/progs/subprog_core.bpf.c testdata/progs/kfunc_missing.bpf.c \
	testdata/progs/core_failed.bpf.c testdata/progs/core_match.bpf.c \
	testdata/progs/core_match_target.c testdata/progs/core_local.bpf.c \
	testdata/progs/core_amb.bpf.c testdata/progs/core_amb_single.c \
	testdata/progs/core_cands.bpf.c testdata/progs/core_cands_target.c \
	testdata/progs/cgroup.bpf.c testdata/progs/netns.bpf.c \
	testdata/progs/xdp.bpf.c testdata/progs/sockmap.bpf.c \
	testdata/progs/kprobe_session.bpf.c testdata/progs/iter.bpf.c \
	testdata/progs/freplace.bpf.c testdata/progs/iter_bare.bpf.c \
	testdata/progs/freplace_bare.bpf.c testdata/progs/ksyscall.bpf.c \
	testdata/progs/uprobe_multi.bpf.c testdata/progs/uprobe_session.bpf.c \
	testdata/progs/sec_def.bpf.c testdata/progs/xdp_frags.bpf.c \
	testdata/progs/tcx.bpf.c testdata/progs/netkit.bpf.c \
	testdata/progs/netfilter.bpf.c testdata/progs/fentry_module.bpf.c \
	testdata/progs/tracing_multi.bpf.c testdata/progs/sec_manual_struct_ops.bpf.c \
	testdata/progs/load_strategy.bpf.c testdata/progs/struct_ops.bpf.c \
	testdata/progs/struct_ops_link.bpf.c testdata/progs/struct_ops_missing.bpf.c \
	testdata/progs/struct_ops_tcp_ops.bpf.c \
	testdata/progs/struct_ops_bad_prog.bpf.c testdata/progs/struct_ops_cases.bpf.c \
	testdata/progs/struct_ops_target.c testdata/progs/map_autocreate.bpf.c \
	testdata/progs/btf_custom.bpf.c testdata/progs/core_custom_target.c \
	testdata/progs/arena.bpf.c testdata/progs/arena_no_map.bpf.c \
	testdata/progs/arena_two_maps.bpf.c testdata/progs/arena_bad_reloc.bpf.c \
	testdata/progs/arena_small.bpf.c testdata/progs/arena_named.bpf.c \
	testdata/progs/dump_data.bpf.c testdata/progs/xdp_update.bpf.c \
	testdata/progs/user_ringbuf.bpf.c testdata/progs/ringbuf_size.bpf.c \
	testdata/progs/map_in_map.bpf.c testdata/progs/map_in_map_bad_inner.bpf.c \
	testdata/progs/map_in_map_errors.bpf.c testdata/progs/live_data.bpf.c \
	testdata/progs/map_pin.bpf.c testdata/progs/map_pin_mismatch.bpf.c \
	testdata/progs/map_attrs.bpf.c testdata/progs/map_attrs_errors.bpf.c \
	testdata/progs/set_insns.bpf.c testdata/progs/map_calls.bpf.c \
	testdata/progs/prog_handlers.bpf.c testdata/progs/map_slots.bpf.c \
	testdata/progs/map_slots_errors.bpf.c testdata/progs/core_ptr.bpf.c \
	testdata/progs/core_enumval.bpf.c testdata/progs/core_enumval_target.c \
	testdata/progs/arena_ptr.bpf.c testdata/progs/arena_ptr_bad_reloc.bpf.c \
	testdata/progs/arena_bss_no_map.bpf.c testdata/progs/arena_bss_bad_reloc.bpf.c \
	testdata/progs/link_arena_bss_use.bpf.c testdata/progs/link_arena_bss_def.bpf.c \
	testdata/progs/arena_default.bpf.c testdata/progs/link_arena_ptr_a.bpf.c \
	testdata/progs/link_arena_ptr_b.bpf.c
C_HDRS := oracle/json.h oracle/oracle.h oracle/usdt_notes.h \
	testdata/progs/module_target.h testdata/progs/tcp_cc.h

.PHONY: format format-check deps

format:
	$(CLANG_FORMAT) -i $(C_SRCS) $(C_HDRS)

format-check:
	$(CLANG_FORMAT) --dry-run --Werror $(C_SRCS) $(C_HDRS)

# Fetches the pinned libbpf source into $(LIBBPF_DIR). Only the C-side builds
# need it: the examples' BPF objects, testdata/progs when regenerating the
# fixtures, the oracle and the benchmark. The Go module build does not. A
# second run verifies the checkout and does nothing else.
deps:
	./scripts/fetch-libbpf.sh "$(LIBBPF_DIR)" "$(LIBBPF_COMMIT)"
