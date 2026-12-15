# SPDX-License-Identifier: LGPL-2.1-only

LIBBPF ?= ../third_party/libbpf
CC ?= cc
CFLAGS ?= -O2 -g -Wall -Wextra -Werror -std=gnu11
CPPFLAGS += -I$(LIBBPF)/include/uapi -I$(LIBBPF)/include

BUILD := build
ORACLE := $(BUILD)/oracle
TRANSCRIPT := $(BUILD)/transcript
ORACLE_SRCS := main.c json.c oracle.c layout.c attr.c open.c load.c attach.c dump.c dump_data.c ringbuf.c perfbuf.c probe.c linker.c dedup.c core.c linfo.c zip.c usdt.c usdt_notes.c kconfig.c subprog.c sanitize.c sec.c struct_ops.c placeholder.c btf_custom.c arena.c user_ringbuf.c btf_parse.c map_in_map.c live_data.c map_attrs.c prepare.c clone.c map_calls.c struct_ops_attach.c prog_handlers.c
ORACLE_HDRS := json.h oracle.h usdt_notes.h
LIBBPF_SRC := $(BUILD)/libbpf/src
LIBBPF_OBJ := $(BUILD)/libbpf-obj
LIBBPF_A := $(LIBBPF_OBJ)/libbpf.a

# The include path and libraries of a binary linked against the pinned
# libbpf built under $(BUILD).
LINK_CPPFLAGS = $(CPPFLAGS) -I$(LIBBPF_SRC) -I$(BUILD)/libbpf/include/uapi -I$(BUILD)/libbpf/include
LINK_LIBS = $(LIBBPF_A) $(shell pkg-config --libs libelf zlib)

# The objects whose .BTF and .BTF.ext the dedup scenario deduplicates.
DEDUP_OBJECTS := $(addprefix ../testdata/progs/,kprobe.bpf.o dump.bpf.o core.bpf.o core_kernel.bpf.o global_data.bpf.o kconfig_types.bpf.o link_a.bpf.o link_b.bpf.o link_text_a.bpf.o link_text_b.bpf.o ringbuf.bpf.o usdt_attach.bpf.o)

# The objects whose .BTF the dedup-concat scenario appends to each other
# and deduplicates: the types they share are there once per object.
DEDUP_CONCAT_OBJECTS := $(addprefix ../testdata/progs/,link_a.bpf.o link_b.bpf.o)

# The objects whose BTF after open the sanitize scenario sanitizes.
SANITIZE_OBJECTS := $(addprefix ../testdata/progs/,kprobe.bpf.o global_data.bpf.o kconfig_types.bpf.o link_ksyms.bpf.o subprog_arg_ctx.bpf.o sanitize_type_tag.bpf.o sanitize_enum64.bpf.o sanitize_float.bpf.o dump.bpf.o percpu.bpf.o)

# The extra config of the linked .kconfig fixtures: CONFIG_TEST for
# kconfig.bpf.o and CONFIG_GOBPFGO_LINKED for link_kconfig.bpf.o. printf turns
# the \n escapes into lines.
LINKER_KCONFIG := CONFIG_TEST=42\nCONFIG_GOBPFGO_LINKED=1234567890123\n

.PHONY: all transcript fixtures sec-fixture struct-ops-fixture placeholder-fixture btf-custom-fixture arena-fixture user-ringbuf-fixture map-in-map-fixture live-data-fixture map-attrs-fixture prepare-fixture clone-fixture map-calls-fixture struct-ops-attach-fixture prog-handlers-fixture load-fixture attach-fixture ringbuf-fixture perfbuf-fixture probe-fixture linker-fixture usdt-fixture subprog-fixture clean

all: $(ORACLE) $(TRANSCRIPT)

$(LIBBPF_A): | $(BUILD)
	@test -f $(LIBBPF)/src/libbpf.c || { \
		echo "LIBBPF=$(LIBBPF) is not a libbpf checkout; run 'make deps' at the repository root or pass LIBBPF=/path/to/libbpf" >&2; \
		exit 1; \
	}
	rm -rf $(BUILD)/libbpf $(LIBBPF_OBJ)
	mkdir -p $(BUILD)/libbpf
	cp -a $(LIBBPF)/src $(BUILD)/libbpf/src
	cp -a $(LIBBPF)/include $(BUILD)/libbpf/include
	$(MAKE) -C $(LIBBPF_SRC) OBJDIR=$(abspath $(LIBBPF_OBJ)) BUILD_STATIC_ONLY=y

$(ORACLE): $(ORACLE_SRCS) $(ORACLE_HDRS) $(LIBBPF_A)
	$(CC) $(LINK_CPPFLAGS) $(CFLAGS) -o $@ $(ORACLE_SRCS) $(LINK_LIBS)

# The transcript harness opens and loads one object with libbpf and exits.
# The libbpf package's root TestLoadTranscript runs it under strace and
# compares its bpf() calls with the port's; it is a binary of its own, so
# that those calls are the load's alone.
transcript: $(TRANSCRIPT)

$(TRANSCRIPT): transcript.c $(LIBBPF_A)
	$(CC) $(LINK_CPPFLAGS) $(CFLAGS) -o $@ transcript.c $(LINK_LIBS)

$(BUILD):
	mkdir -p $@

fixtures: $(ORACLE)
	mkdir -p ../testdata/oracle
	$(ORACLE) layout > ../testdata/oracle/layout.json
	$(ORACLE) attr > ../testdata/oracle/attr.json
	$(ORACLE) open ../testdata/progs/kprobe.bpf.o > ../testdata/oracle/open.json
	$(ORACLE) open ../testdata/progs/global_data.bpf.o > ../testdata/oracle/open-global-data.json
	$(ORACLE) open ../testdata/progs/kconfig.bpf.o > ../testdata/oracle/open-kconfig.json
	$(ORACLE) open ../testdata/progs/kconfig_types.bpf.o > ../testdata/oracle/open-kconfig-types.json
	$(ORACLE) open ../testdata/progs/link_ksyms.bpf.o > ../testdata/oracle/open-ksyms.json
	$(ORACLE) open ../testdata/progs/link_ksyms_addr.bpf.o > ../testdata/oracle/open-ksyms-addr.json
	$(ORACLE) open ../testdata/progs/link_ksyms_weak.bpf.o > ../testdata/oracle/open-ksyms-weak.json
	$(ORACLE) open ../testdata/progs/subprog_hidden.bpf.o > ../testdata/oracle/open-subprog-hidden.json
	$(ORACLE) open ../testdata/progs/subprog_arg_ctx.bpf.o > ../testdata/oracle/open-subprog-arg-ctx.json
	$(ORACLE) open ../testdata/progs/percpu.bpf.o > ../testdata/oracle/open-percpu.json
	$(ORACLE) open ../testdata/progs/ringbuf_size.bpf.o > ../testdata/oracle/open-ringbuf-size.json
	$(ORACLE) open ../testdata/progs/map_pin.bpf.o > ../testdata/oracle/open-map-pin.json
	$(ORACLE) open ../testdata/progs/map_attrs.bpf.o > ../testdata/oracle/open-map-attrs.json
	$(ORACLE) open ../testdata/progs/arena_default.bpf.o > ../testdata/oracle/open-arena-default.json
	$(ORACLE) kconfig ../testdata/progs/kconfig_types.bpf.o > ../testdata/oracle/kconfig.json
	$(ORACLE) dump ../testdata/progs/dump.bpf.o > ../testdata/oracle/dump.txt
	$(ORACLE) dump-decl ../testdata/progs/dump.bpf.o > ../testdata/oracle/dump-decl.txt
	$(ORACLE) dump-decl-strip ../testdata/progs/dump.bpf.o > ../testdata/oracle/dump-decl-strip.txt
	$(ORACLE) dump-data ../testdata/progs/dump_data.bpf.o > ../testdata/oracle/dump-data.json
	$(ORACLE) dump-tags-btf > ../testdata/oracle/tags.btf
	$(ORACLE) dump ../testdata/oracle/tags.btf > ../testdata/oracle/dump-tags.txt
	$(ORACLE) dump-decl ../testdata/oracle/tags.btf > ../testdata/oracle/dump-decl-tags.txt
	$(ORACLE) core ../testdata/progs/core.bpf.o > ../testdata/oracle/core.json
	$(ORACLE) core-reloc ../testdata/progs/core.bpf.o ../testdata/progs/core_target.bpf.o > ../testdata/oracle/core-reloc.json
	$(ORACLE) core-reloc ../testdata/progs/subprog_core.bpf.o ../testdata/progs/core_target.bpf.o > ../testdata/oracle/core-reloc-subprog.json
	$(ORACLE) core ../testdata/progs/core_match.bpf.o > ../testdata/oracle/core-match.json
	$(ORACLE) core-match ../testdata/progs/core_match.bpf.o ../testdata/progs/core_match_target.bpf.o > ../testdata/oracle/core-match-reloc.json
	$(ORACLE) core-match ../testdata/progs/core_local.bpf.o ../testdata/progs/core_target.bpf.o > ../testdata/oracle/core-local-reloc.json
	$(ORACLE) core-match ../testdata/progs/core_amb.bpf.o ../testdata/progs/core_cands_target.bpf.o > ../testdata/oracle/core-amb-reloc.json
	$(ORACLE) core-match ../testdata/progs/core_amb.bpf.o ../testdata/progs/core_amb_single.bpf.o > ../testdata/oracle/core-amb-single-reloc.json
	$(ORACLE) core-match ../testdata/progs/core_cands.bpf.o ../testdata/progs/core_cands_target.bpf.o > ../testdata/oracle/core-cands-reloc.json
	$(ORACLE) core-match ../testdata/progs/core_enumval.bpf.o ../testdata/progs/core_enumval_target.bpf.o > ../testdata/oracle/core-enumval-reloc.json
	$(ORACLE) linfo > ../testdata/oracle/linfo.json
	$(ORACLE) zip > ../testdata/oracle/zip.json
	$(ORACLE) dedup $(DEDUP_OBJECTS) > ../testdata/oracle/dedup.json
	$(ORACLE) dedup-concat $(DEDUP_CONCAT_OBJECTS) > ../testdata/oracle/dedup-concat.json
	$(ORACLE) sanitize $(SANITIZE_OBJECTS) > ../testdata/oracle/sanitize.json
	$(ORACLE) btf-parse > ../testdata/oracle/btf-parse.json

# The section-definition scenario only opens sec_def.bpf.o, and
# sec_manual_struct_ops.bpf.o, which libbpf refuses to open, and needs no
# privileges.
sec-fixture: $(ORACLE)
	mkdir -p ../testdata/oracle
	$(ORACLE) sec ../testdata/progs/sec_def.bpf.o > ../testdata/oracle/sec.json
	$(ORACLE) sec ../testdata/progs/sec_manual_struct_ops.bpf.o > ../testdata/oracle/sec-manual-struct-ops.json

# The struct_ops scenario opens, loads and attaches each struct_ops object as
# root: the attach registers each TCP congestion control for a moment, then
# destroys the link. struct_ops_link.bpf.o needs Linux 6.4.
STRUCT_OPS_OBJECTS := struct_ops struct_ops_link struct_ops_missing struct_ops_bad_prog struct_ops_cases

struct-ops-fixture: $(ORACLE)
	mkdir -p ../testdata/oracle
	for obj in $(STRUCT_OPS_OBJECTS); do \
		sudo -n $(ORACLE) struct-ops ../testdata/progs/$$obj.bpf.o > ../testdata/oracle/$$(echo $$obj | tr _ -).json || exit 1; \
	done

# The placeholder scenario loads map_autocreate.bpf.o and creates an array
# for bpf_map__reuse_fd, so it runs as root.
placeholder-fixture: $(ORACLE)
	mkdir -p ../testdata/oracle
	sudo -n $(ORACLE) placeholder ../testdata/progs/map_autocreate.bpf.o > ../testdata/oracle/placeholder.json

# The btf_custom_path scenario loads btf_custom.bpf.o against
# core_custom_target.bpf.o and loads the custom path cases, whose errors
# libbpf reports after the load probe, so it runs as root.
btf-custom-fixture: $(ORACLE)
	mkdir -p ../testdata/oracle
	sudo -n $(ORACLE) btf-custom ../testdata/progs > ../testdata/oracle/btf-custom.json

# The arena scenario loads arena.bpf.o, maps its arena and attaches its
# programs to the getppid tracepoint, so it runs as root on a kernel with
# BPF arenas, Linux 6.9 or newer.
arena-fixture: $(ORACLE)
	mkdir -p ../testdata/oracle
	sudo -n $(ORACLE) arena ../testdata/progs > ../testdata/oracle/arena.json

# The user ring buffer scenario loads user_ringbuf.bpf.o, attaches it to the
# getppid tracepoint and produces records for it, so it runs as root on a
# kernel with user ring buffers and the bpf_dynptr_size kfunc, Linux 6.4 or
# newer.
user-ringbuf-fixture: $(ORACLE)
	mkdir -p ../testdata/oracle
	sudo -n $(ORACLE) user-ringbuf ../testdata/progs/user_ringbuf.bpf.o > ../testdata/oracle/user-ringbuf.json

# The map-in-map scenario loads map_in_map.bpf.o and the refused objects,
# creates inner maps, puts them in the outer maps and attaches read_inner to
# the getppid tracepoint, so it runs as root.
map-in-map-fixture: $(ORACLE)
	mkdir -p ../testdata/oracle
	sudo -n $(ORACLE) map-in-map ../testdata/progs > ../testdata/oracle/map-in-map.json

# The live-data scenario loads live_data.bpf.o, writes through the mapped
# internal maps and attaches read_globals to the getppid tracepoint, so it
# runs as root.
live-data-fixture: $(ORACLE)
	mkdir -p ../testdata/oracle
	sudo -n $(ORACLE) live-data ../testdata/progs > ../testdata/oracle/live-data.json

# The map-attrs scenario pins maps under a new directory on /sys/fs/bpf,
# which it removes at the end, loads map_pin.bpf.o twice and attaches its
# program to the getppid tracepoint, and loads bloom filters, so it runs as
# root on Linux 5.16 or newer.
map-attrs-fixture: $(ORACLE)
	mkdir -p ../testdata/oracle
	sudo -n $(ORACLE) map-attrs ../testdata/progs > ../testdata/oracle/map-attrs.json

# The prepare scenario prepares and loads load_strategy.bpf.o and
# set_insns.bpf.o, attaches a socket filter to a socket pair and pins maps
# under a new directory on /sys/fs/bpf, which it removes at the end, so it
# runs as root.
prepare-fixture: $(ORACLE)
	mkdir -p ../testdata/oracle
	sudo -n $(ORACLE) prepare ../testdata/progs > ../testdata/oracle/prepare.json

# The clone scenario prepares and loads load_strategy.bpf.o, clones its
# programs and puts a clone into a devmap, so it runs as root.
clone-fixture: $(ORACLE)
	mkdir -p ../testdata/oracle
	sudo -n $(ORACLE) clone ../testdata/progs > ../testdata/oracle/clone.json

# The map-calls scenario prepares and loads map_calls.bpf.o, creates an
# array for bpf_map__reuse_fd and loads XDP programs, so it runs as root.
map-calls-fixture: $(ORACLE)
	mkdir -p ../testdata/oracle
	sudo -n $(ORACLE) map-calls ../testdata/progs > ../testdata/oracle/map-calls.json

# The struct-ops-attach scenario loads the struct_ops objects, registers
# TCP congestion controls for a moment and makes a cgroup under the cgroup
# v2 mount, so it runs as root. Its output depends on whether the kernel
# attaches struct_ops to cgroups: struct-ops-attach.json comes from a kernel
# without that, struct-ops-attach-cgroup.json from one with bpf_tcp_ops,
# with STRUCT_OPS_ATTACH_FIXTURE=struct-ops-attach-cgroup.json.
STRUCT_OPS_ATTACH_FIXTURE ?= struct-ops-attach.json

struct-ops-attach-fixture: $(ORACLE)
	mkdir -p ../testdata/oracle
	sudo -n $(ORACLE) struct-ops-attach ../testdata/progs > ../testdata/oracle/$(STRUCT_OPS_ATTACH_FIXTURE)

# The prog-handlers scenario registers custom section handlers, opens
# prog_handlers.bpf.o under them, and loads and attaches its programs, so
# it runs as root.
prog-handlers-fixture: $(ORACLE)
	mkdir -p ../testdata/oracle
	sudo -n $(ORACLE) prog-handlers ../testdata/progs > ../testdata/oracle/prog-handlers.json

load-fixture: $(ORACLE)
	mkdir -p ../testdata/oracle
	sudo -n $(ORACLE) load ../testdata/progs/kprobe.bpf.o > ../testdata/oracle/load.json

attach-fixture: $(ORACLE)
	mkdir -p ../testdata/oracle
	sudo -n $(ORACLE) attach ../testdata/progs > ../testdata/oracle/attach.json

ringbuf-fixture: $(ORACLE)
	mkdir -p ../testdata/oracle
	sudo -n $(ORACLE) ringbuf ../testdata/progs/ringbuf.bpf.o > ../testdata/oracle/ringbuf.json

perfbuf-fixture: $(ORACLE)
	mkdir -p ../testdata/oracle
	sudo -n $(ORACLE) perfbuf ../testdata/progs/perfbuf.bpf.o > ../testdata/oracle/perfbuf.json

probe-fixture: $(ORACLE)
	mkdir -p ../testdata/oracle
	sudo -n $(ORACLE) probe > ../testdata/oracle/probe.json

linker-fixture: $(ORACLE)
	mkdir -p ../testdata/oracle
	$(ORACLE) linker ../testdata/progs/kprobe.bpf.o > ../testdata/oracle/linker.json
	$(ORACLE) linker ../testdata/progs/link_a.bpf.o ../testdata/progs/link_b.bpf.o > ../testdata/oracle/linker-merge.json
	$(ORACLE) linker ../testdata/progs/link_b.bpf.o ../testdata/progs/link_a.bpf.o > ../testdata/oracle/linker-merge-reverse.json
	$(ORACLE) linker ../testdata/progs/link_text_a.bpf.o ../testdata/progs/link_text_b.bpf.o > ../testdata/oracle/linker-text.json
	$(ORACLE) linker ../testdata/progs/link_extern_a.bpf.o ../testdata/progs/link_extern_b.bpf.o > ../testdata/oracle/linker-extern.json
	$(ORACLE) linker ../testdata/progs/link_extern_b.bpf.o ../testdata/progs/link_extern_a.bpf.o > ../testdata/oracle/linker-extern-reverse.json
	$(ORACLE) linker ../testdata/progs/link_extern_weak.bpf.o ../testdata/progs/link_extern_b.bpf.o > ../testdata/oracle/linker-extern-weak.json
	$(ORACLE) linker ../testdata/progs/link_extern_a.bpf.o > ../testdata/oracle/linker-extern-unresolved.json
	$(ORACLE) linker-kconfig "$$(printf '$(LINKER_KCONFIG)')" ../testdata/progs/kconfig.bpf.o > ../testdata/oracle/linker-kconfig.json
	$(ORACLE) linker-kconfig "$$(printf '$(LINKER_KCONFIG)')" ../testdata/progs/kconfig.bpf.o ../testdata/progs/link_kconfig.bpf.o > ../testdata/oracle/linker-kconfig-merge.json
	$(ORACLE) linker-kconfig "$$(printf '$(LINKER_KCONFIG)')" ../testdata/progs/link_kconfig.bpf.o ../testdata/progs/kconfig.bpf.o > ../testdata/oracle/linker-kconfig-merge-reverse.json
	$(ORACLE) linker ../testdata/progs/link_ksyms.bpf.o > ../testdata/oracle/linker-ksyms.json
	$(ORACLE) linker ../testdata/progs/kconfig.bpf.o ../testdata/progs/link_ksyms.bpf.o > ../testdata/oracle/linker-kconfig-ksyms.json
	$(ORACLE) linker ../testdata/progs/link_ksyms_addr.bpf.o > ../testdata/oracle/linker-ksyms-addr.json
	$(ORACLE) linker ../testdata/progs/link_ksyms_weak.bpf.o > ../testdata/oracle/linker-ksyms-weak.json
	$(ORACLE) linker ../testdata/progs/link_map_extern.bpf.o ../testdata/progs/link_map_def.bpf.o > ../testdata/oracle/linker-map-extern.json
	$(ORACLE) linker ../testdata/progs/link_map_def.bpf.o ../testdata/progs/link_map_extern.bpf.o > ../testdata/oracle/linker-map-extern-reverse.json
	$(ORACLE) linker ../testdata/progs/link_map_extern.bpf.o > ../testdata/oracle/linker-map-extern-unresolved.json
	$(ORACLE) linker ../testdata/progs/link_arena_ptr_a.bpf.o ../testdata/progs/link_arena_ptr_b.bpf.o > ../testdata/oracle/linker-arena-ptr.json

subprog-fixture: $(ORACLE)
	mkdir -p ../testdata/oracle
	$(ORACLE) subprog ../testdata/progs/subprog.bpf.o > ../testdata/oracle/subprog.json
	$(ORACLE) subprog ../testdata/progs/subprog_callback.bpf.o > ../testdata/oracle/subprog-callback.json
	$(ORACLE) subprog ../testdata/progs/subprog_hidden.bpf.o > ../testdata/oracle/subprog-hidden.json
	$(ORACLE) subprog ../testdata/progs/subprog_arg_ctx.bpf.o > ../testdata/oracle/subprog-arg-ctx.json
	$(ORACLE) subprog ../testdata/progs/callx.bpf.o > ../testdata/oracle/subprog-callx.json
	$(ORACLE) subprog ../testdata/progs/exception_cb.bpf.o > ../testdata/oracle/subprog-exception-cb.json
	$(ORACLE) subprog ../testdata/progs/exception_cb_direct.bpf.o > ../testdata/oracle/subprog-exception-cb-direct.json
	$(ORACLE) subprog ../testdata/progs/subprog_core.bpf.o > ../testdata/oracle/subprog-core.json
	$(ORACLE) subprog ../testdata/progs/link_text_a.bpf.o ../testdata/progs/link_text_b.bpf.o > ../testdata/oracle/subprog-link-text.json
	$(ORACLE) subprog ../testdata/progs/link_text_b.bpf.o ../testdata/progs/link_text_a.bpf.o > ../testdata/oracle/subprog-link-text-reverse.json
	$(ORACLE) subprog ../testdata/progs/link_extern_a.bpf.o ../testdata/progs/link_extern_b.bpf.o > ../testdata/oracle/subprog-link-extern.json
	$(ORACLE) subprog ../testdata/progs/link_extern_b.bpf.o ../testdata/progs/link_extern_a.bpf.o > ../testdata/oracle/subprog-link-extern-reverse.json

# The USDT target is a host program, built by testdata/progs; this target
# does not rebuild it. The scenario needs an x86-64 host and no privileges.
usdt-fixture: $(ORACLE)
	mkdir -p ../testdata/oracle
	$(ORACLE) usdt ../testdata/progs/usdt_target > ../testdata/oracle/usdt.json

clean:
	rm -rf $(BUILD)
