// SPDX-License-Identifier: LGPL-2.1-only

// Command step04 attaches an fentry program to the kernel function
// do_sys_openat2, opens /etc/hostname four times and prints how many calls
// the program counted. It needs a kernel built with BTF. Run it as root
// from this directory, after make in examples/.
package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"

	"github.com/gobpfgo/gobpfgo/bpf"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "step04:", err)
		os.Exit(1)
	}
}

func run() error {
	obj, err := bpf.OpenFile("open_fentry.bpf.o", nil)
	if err != nil {
		return err
	}
	defer obj.Close()

	// The load resolves fentry/do_sys_openat2 against the kernel's BTF.
	if err := obj.Load(); err != nil {
		return err
	}

	prog := obj.Program("fentry_openat2")
	if prog == nil {
		return errors.New("no program named fentry_openat2 in the object")
	}

	// AttachTrace takes no target: the load already resolved it from the
	// section name.
	link, err := prog.AttachTrace()
	if err != nil {
		return err
	}
	defer link.Destroy()

	for range 4 {
		f, err := os.Open("/etc/hostname")
		if err != nil {
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
	}

	counts := obj.Map("counts")
	if counts == nil {
		return errors.New("no map named counts in the object")
	}
	key := make([]byte, 4)
	value := make([]byte, 8)
	if err := counts.Lookup(key, value, 0); err != nil {
		return err
	}
	fmt.Printf("do_sys_openat2 calls counted: %d\n", binary.NativeEndian.Uint64(value))
	return nil
}
