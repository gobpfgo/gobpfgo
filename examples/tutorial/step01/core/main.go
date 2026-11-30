// SPDX-License-Identifier: LGPL-2.1-only

// Command core is step01 written against the libbpf core package
// instead of the bpf layer. Run it as root from the step01 directory
// with go run ./core.
package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"

	"github.com/gobpfgo/gobpfgo/libbpf"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "core:", err)
		os.Exit(1)
	}
}

func run() error {
	obj, err := libbpf.BpfObjectOpenFile("open_count.bpf.o", nil)
	if err != nil {
		return err
	}
	defer libbpf.BpfObjectClose(obj)

	if err := libbpf.BpfObjectLoad(obj); err != nil {
		return err
	}

	prog := libbpf.BpfObjectFindProgramByName(obj, "handle_open")
	if prog == nil {
		return errors.New("no program named handle_open in the object")
	}

	link, err := libbpf.BpfProgramAttachTracepoint(prog, "syscalls", "sys_enter_openat")
	if err != nil {
		return err
	}
	defer libbpf.BpfLinkDestroy(link)

	for range 5 {
		f, err := os.Open("/etc/hostname")
		if err != nil {
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
	}

	counts := libbpf.BpfObjectFindMapByName(obj, "counts")
	if counts == nil {
		return errors.New("no map named counts in the object")
	}

	key := make([]byte, 4)
	value := make([]byte, 8)
	if err := libbpf.BpfMapLookupElem(counts, key, value, 0); err != nil {
		return err
	}

	count := binary.NativeEndian.Uint64(value)
	fmt.Printf("openat calls counted: %d\n", count)
	return nil
}
