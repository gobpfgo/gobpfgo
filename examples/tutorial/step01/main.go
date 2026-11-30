// SPDX-License-Identifier: LGPL-2.1-only

// Command step01 attaches a tracepoint program to sys_enter_openat,
// opens /etc/hostname five times and prints how many openat calls the
// program counted. Run it as root from this directory, after make in
// examples/.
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
		fmt.Fprintln(os.Stderr, "step01:", err)
		os.Exit(1)
	}
}

func run() error {
	// Parse the ELF object. Nothing reaches the kernel yet.
	obj, err := bpf.OpenFile("open_count.bpf.o", nil)
	if err != nil {
		return err
	}
	defer obj.Close()

	// Create the counts map and load handle_open through the verifier.
	if err := obj.Load(); err != nil {
		return err
	}

	prog := obj.Program("handle_open")
	if prog == nil {
		return errors.New("no program named handle_open in the object")
	}

	// From here on the kernel runs handle_open on every openat(2) call,
	// from any process, until the link is destroyed.
	link, err := prog.AttachTracepoint("syscalls", "sys_enter_openat")
	if err != nil {
		return err
	}
	defer link.Destroy()

	for range 5 {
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

	// The key is a __u32 and the value a __u64, in the host byte order.
	key := make([]byte, 4)
	value := make([]byte, 8)
	if err := counts.Lookup(key, value, 0); err != nil {
		return err
	}

	count := binary.NativeEndian.Uint64(value)
	fmt.Printf("openat calls counted: %d\n", count)
	return nil
}
