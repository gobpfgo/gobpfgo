# SPDX-License-Identifier: LGPL-2.1-only

CLANG ?= clang
CC ?= cc
LIBBPF ?= ../../third_party/libbpf

# Keep the debug info independent of the checkout path, so the checked-in
# object is the same no matter where the repository is cloned.
DEBUG_DIR ?= /build/gobpfgo/testdata/progs

# Target BTF for the CO-RE tests: plain C, never loaded, built for its BTF.
TARGET_OBJS := core_target.bpf.o core_match_target.bpf.o \
	core_cands_target.bpf.o core_amb_single.bpf.o struct_ops_target.bpf.o \
	core_custom_target.bpf.o core_enumval_target.bpf.o

# The map-in-map definitions libbpf refuses at open: one object per case of
# map_in_map_errors.bpf.c, built with -DMIM_CASE_<case>.
MIM_ERROR_CASES := not_last hash value_size sized not_ptr inner_int \
	prog_struct nested inner_untyped inner_pinned
MIM_ERROR_OBJS := $(MIM_ERROR_CASES:%=map_in_map_err_%.bpf.o)

# The pinning, numa_node and map_extra members libbpf refuses at open: one
# object per case of map_attrs_errors.bpf.c, built with -DMA_CASE_<case>.
MA_ERROR_CASES := pinning_value numa_ulong extra_int extra_pair extra_ptr
MA_ERROR_OBJS := $(MA_ERROR_CASES:%=map_attrs_err_%.bpf.o)

# The map definition members and .maps slot initializers libbpf refuses at
# open: one object per case of map_slots_errors.bpf.c, built with
# -DMS_CASE_<case>. prog_sec opens as built; its test renames a symbol.
MS_ERROR_CASES := unknown inner_unknown array_values key_conflict mim_prog \
	mim_data hash_key prog_subprog prog_sec
MS_ERROR_OBJS := $(MS_ERROR_CASES:%=map_slots_err_%.bpf.o)

# map_slots.bpf.c with its program array's target program MANUAL.
MS_MANUAL_OBJS := map_slots_manual.bpf.o

# v1 selects the legacy atomic encoding. Newer CPUs emit the BPF_ATOMIC
# fetch-add form, which the 5.10 floor rejects with reserved fields.
BPF_OBJS := kprobe.bpf.o core.bpf.o core_kernel.bpf.o core_missing.bpf.o \
	core_module.bpf.o core_module_target.bpf.o \
	tracepoint.bpf.o tracepoint_alt.bpf.o uprobe.bpf.o fentry.bpf.o \
	raw_tp.bpf.o cookie.bpf.o kprobe_multi.bpf.o lsm.bpf.o dump.bpf.o \
	ringbuf.bpf.o perfbuf.bpf.o link_a.bpf.o link_b.bpf.o \
	link_text_a.bpf.o link_text_b.bpf.o global_data.bpf.o \
	kconfig.bpf.o kconfig_types.bpf.o usdt_attach.bpf.o subprog.bpf.o \
	subprog_callback.bpf.o link_extern_a.bpf.o link_extern_b.bpf.o \
	link_extern_weak.bpf.o link_kconfig.bpf.o link_ksyms.bpf.o \
	link_ksyms_addr.bpf.o link_ksyms_weak.bpf.o \
	link_map_extern.bpf.o link_map_def.bpf.o subprog_hidden.bpf.o \
	subprog_arg_ctx.bpf.o sanitize_type_tag.bpf.o sanitize_enum64.bpf.o \
	sanitize_float.bpf.o percpu.bpf.o percpu_unused.bpf.o callx.bpf.o \
	exception_cb.bpf.o exception_cb_direct.bpf.o subprog_core.bpf.o \
	kfunc_missing.bpf.o core_failed.bpf.o core_match.bpf.o \
	core_local.bpf.o core_amb.bpf.o core_cands.bpf.o cgroup.bpf.o \
	netns.bpf.o xdp.bpf.o sockmap.bpf.o kprobe_session.bpf.o iter.bpf.o \
	freplace.bpf.o iter_bare.bpf.o freplace_bare.bpf.o ksyscall.bpf.o \
	uprobe_multi.bpf.o uprobe_session.bpf.o sec_def.bpf.o xdp_frags.bpf.o \
	tcx.bpf.o netkit.bpf.o netfilter.bpf.o fentry_module.bpf.o \
	tracing_multi.bpf.o sec_manual_struct_ops.bpf.o load_strategy.bpf.o \
	struct_ops.bpf.o struct_ops_link.bpf.o struct_ops_missing.bpf.o \
	struct_ops_tcp_ops.bpf.o \
	struct_ops_bad_prog.bpf.o struct_ops_cases.bpf.o map_autocreate.bpf.o \
	btf_custom.bpf.o arena.bpf.o arena_no_map.bpf.o arena_two_maps.bpf.o \
	arena_bad_reloc.bpf.o arena_small.bpf.o arena_named.bpf.o arena_ptr.bpf.o \
	arena_ptr_bad_reloc.bpf.o arena_bss_no_map.bpf.o arena_bss_bad_reloc.bpf.o \
	link_arena_bss_use.bpf.o link_arena_bss_def.bpf.o arena_default.bpf.o \
	link_arena_ptr_a.bpf.o link_arena_ptr_b.bpf.o \
	dump_data.bpf.o \
	xdp_update.bpf.o user_ringbuf.bpf.o ringbuf_size.bpf.o map_in_map.bpf.o \
	map_in_map_bad_inner.bpf.o live_data.bpf.o map_pin.bpf.o \
	map_pin_mismatch.bpf.o map_attrs.bpf.o set_insns.bpf.o map_calls.bpf.o \
	prog_handlers.bpf.o map_slots.bpf.o core_ptr.bpf.o core_enumval.bpf.o \
	$(MIM_ERROR_OBJS) $(MA_ERROR_OBJS) $(MS_ERROR_OBJS) $(MS_MANUAL_OBJS) \
	$(TARGET_OBJS)

# A big-endian build of kprobe.bpf.c, for the linker's refusal of
# big-endian input: libbpf's linker would write a big-endian object.
BPFEB_OBJS := kprobe_be.bpf.o

# A host program with SystemTap SDT probes for the USDT parser. It is built
# with the host compiler, kept unstripped so .note.stapsdt and the symbols
# stay, and is not part of all.
USDT_TARGET := usdt_target

# The USDT attach target runs in the tests, on every kernel tier. It is an
# x86-64 static PIE without a C library, so it does not depend on the host's
# C library version and still loads at a random base. It is not part of all.
USDT_LOOP_TARGET := usdt_loop_target

# The USDT semaphore target is built the same way. Its gobpfgo:sema probe has
# a call site with a semaphore and one without, and it prints the semaphore
# value, so the tests can watch the kernel's reference counter.
USDT_SEMA_TARGET := usdt_sema_target

.PHONY: all clean check-libbpf

all: check-libbpf $(BPF_OBJS) $(BPFEB_OBJS)

check-libbpf:
	@test -f $(LIBBPF)/src/bpf_helpers.h || { \
		echo "libbpf not found at $(LIBBPF); run 'make deps' at the repository root or pass LIBBPF=/path/to/libbpf" >&2; \
		exit 1; \
	}

%.bpf.o: %.bpf.c | check-libbpf
	$(CLANG) -O2 -g -target bpf -mcpu=v1 -D__TARGET_ARCH_x86 \
		-fdebug-compilation-dir=$(DEBUG_DIR) \
		-I$(LIBBPF)/include/uapi -I$(LIBBPF)/src \
		-c $< -o $@

$(MIM_ERROR_OBJS): map_in_map_err_%.bpf.o: map_in_map_errors.bpf.c | check-libbpf
	$(CLANG) -O2 -g -target bpf -mcpu=v1 -D__TARGET_ARCH_x86 \
		-DMIM_CASE_$* -fdebug-compilation-dir=$(DEBUG_DIR) \
		-I$(LIBBPF)/include/uapi -I$(LIBBPF)/src \
		-c $< -o $@

$(MA_ERROR_OBJS): map_attrs_err_%.bpf.o: map_attrs_errors.bpf.c | check-libbpf
	$(CLANG) -O2 -g -target bpf -mcpu=v1 -D__TARGET_ARCH_x86 \
		-DMA_CASE_$* -fdebug-compilation-dir=$(DEBUG_DIR) \
		-I$(LIBBPF)/include/uapi -I$(LIBBPF)/src \
		-c $< -o $@

$(MS_ERROR_OBJS): map_slots_err_%.bpf.o: map_slots_errors.bpf.c | check-libbpf
	$(CLANG) -O2 -g -target bpf -mcpu=v1 -D__TARGET_ARCH_x86 \
		-DMS_CASE_$* -fdebug-compilation-dir=$(DEBUG_DIR) \
		-I$(LIBBPF)/include/uapi -I$(LIBBPF)/src \
		-c $< -o $@

$(MS_MANUAL_OBJS): map_slots.bpf.c | check-libbpf
	$(CLANG) -O2 -g -target bpf -mcpu=v1 -D__TARGET_ARCH_x86 \
		-DMAP_SLOTS_MANUAL -fdebug-compilation-dir=$(DEBUG_DIR) \
		-I$(LIBBPF)/include/uapi -I$(LIBBPF)/src \
		-c $< -o $@

$(BPFEB_OBJS): %_be.bpf.o: %.bpf.c | check-libbpf
	$(CLANG) -O2 -g -target bpfeb -mcpu=v1 -D__TARGET_ARCH_x86 \
		-fdebug-compilation-dir=$(DEBUG_DIR) \
		-I$(LIBBPF)/include/uapi -I$(LIBBPF)/src \
		-c $< -o $@

$(TARGET_OBJS): %.bpf.o: %.c | check-libbpf
	$(CLANG) -O2 -g -target bpf -mcpu=v1 -D__TARGET_ARCH_x86 \
		-fdebug-compilation-dir=$(DEBUG_DIR) \
		-I$(LIBBPF)/include/uapi -I$(LIBBPF)/src \
		-c $< -o $@

$(USDT_TARGET): usdt_target.c
	$(CC) -O2 -Wall -Wextra -Werror -o $@ $<

$(USDT_LOOP_TARGET) $(USDT_SEMA_TARGET): %: %.c
	$(CC) -O2 -Wall -Wextra -Werror -fno-stack-protector -nostdlib \
		-static-pie -o $@ $<

clean:
	rm -f $(BPF_OBJS) $(BPFEB_OBJS) $(USDT_TARGET) $(USDT_LOOP_TARGET) $(USDT_SEMA_TARGET)
