# SPDX-License-Identifier: LGPL-2.1-only
#
# Builds every tutorial/*/*.bpf.c into a .bpf.o next to it.
#
#   make                      build with the libbpf checkout at ../third_party/libbpf
#                             (run make deps first, here or at the repository root)
#   make LIBBPF=/src/libbpf   build with another libbpf checkout
#   make VMLINUX_BTF=file     generate vmlinux.h from another kernel's BTF,
#                             when vmlinux.h is missing or older than file
#   make clean                remove the built objects and vmlinux.h

CLANG ?= clang
BPFTOOL ?= bpftool
LIBBPF ?= ../third_party/libbpf

# The running kernel's BTF, from which vmlinux.h is generated.
VMLINUX_BTF ?= /sys/kernel/btf/vmlinux

# The BPF target needs the architecture for the PT_REGS macros of
# bpf_tracing.h: x86 on x86_64 hosts, arm64 on aarch64 hosts.
ARCH := $(shell uname -m | sed -e 's/x86_64/x86/' -e 's/aarch64/arm64/')

BPF_SRCS := $(wildcard tutorial/*/*.bpf.c)
BPF_OBJS := $(BPF_SRCS:.bpf.c=.bpf.o)

# The CO-RE programs include "vmlinux.h", which -I. finds in this
# directory. They rebuild when it changes; the other programs do not need it.
CORE_SRCS := $(shell grep -l 'include "vmlinux.h"' $(BPF_SRCS))
CORE_OBJS := $(CORE_SRCS:.bpf.c=.bpf.o)

.PHONY: all clean check-libbpf deps

all: check-libbpf $(BPF_OBJS)

# The fetch lives at the repository root; from here it is one command anyway.
deps:
	$(MAKE) -C .. deps

check-libbpf:
	@test -f $(LIBBPF)/src/bpf_helpers.h || { \
		echo "libbpf not found at $(LIBBPF); run 'make deps' (here or at the repository root) or pass LIBBPF=/path/to/libbpf" >&2; \
		exit 1; \
	}

# vmlinux.h declares every type in the kernel's BTF as C. The kernel dates
# the BTF file during the current boot, so after a reboot the file is newer
# than the header and make generates it again for the running kernel.
vmlinux.h: $(VMLINUX_BTF)
	$(BPFTOOL) btf dump file $< format c > $@.tmp
	mv $@.tmp $@

$(CORE_OBJS): vmlinux.h

%.bpf.o: %.bpf.c | check-libbpf
	$(CLANG) -O2 -g -target bpf -D__TARGET_ARCH_$(ARCH) \
		-I. -I$(LIBBPF)/include/uapi -I$(LIBBPF)/src \
		-c $< -o $@

clean:
	rm -f $(BPF_OBJS) vmlinux.h vmlinux.h.tmp
