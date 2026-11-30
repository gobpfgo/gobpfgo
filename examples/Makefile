# SPDX-License-Identifier: LGPL-2.1-only
#
# Builds every tutorial/*/*.bpf.c into a .bpf.o next to it.
#
#   make                      build with the libbpf checkout at ../../libbpf
#   make LIBBPF=/src/libbpf   build with another libbpf checkout
#   make clean                remove the built objects

CLANG ?= clang
LIBBPF ?= ../../libbpf

# The BPF target needs the architecture for the PT_REGS macros of
# bpf_tracing.h: x86 on x86_64 hosts, arm64 on aarch64 hosts.
ARCH := $(shell uname -m | sed -e 's/x86_64/x86/' -e 's/aarch64/arm64/')

BPF_SRCS := $(wildcard tutorial/*/*.bpf.c)
BPF_OBJS := $(BPF_SRCS:.bpf.c=.bpf.o)

.PHONY: all clean

all: $(BPF_OBJS)

%.bpf.o: %.bpf.c
	$(CLANG) -O2 -g -target bpf -D__TARGET_ARCH_$(ARCH) \
		-I$(LIBBPF)/include/uapi -I$(LIBBPF)/src \
		-c $< -o $@

clean:
	rm -f $(BPF_OBJS)
