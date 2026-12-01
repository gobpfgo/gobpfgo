// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

// transcript opens one object with libbpf's default options, loads it and
// closes it. It is a binary of its own, not an oracle scenario, so that the
// bpf() system calls strace records while it runs are the open and load of
// the object and nothing else; TestLoadTranscript in the libbpf package
// compares them with the port's. It prints nothing unless a step fails.

#include "libbpf.h"

#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
	struct bpf_object *obj;
	long err;

	if (argc != 2) {
		fprintf(stderr, "usage: %s <object>\n", argv[0]);
		return 2;
	}

	obj = bpf_object__open_file(argv[1], NULL);
	err = libbpf_get_error(obj);
	if (err) {
		fprintf(stderr, "open %s: %s\n", argv[1], strerror((int)-err));
		return 1;
	}

	err = bpf_object__load(obj);
	if (err)
		fprintf(stderr, "load %s: %s\n", argv[1], strerror((int)-err));

	bpf_object__close(obj);
	return err ? 1 : 0;
}
