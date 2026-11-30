// SPDX-License-Identifier: LGPL-2.1-only

// Command step02 attaches a tracepoint program to sys_enter_openat that
// counts openat calls per file name, opens /etc/hostname three times and
// /etc/hosts twice, and prints every name in the map with its count. Run it
// as root from this directory, after make in examples/.
package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"

	"github.com/gobpfgo/gobpfgo/bpf"
	"golang.org/x/sys/unix"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "step02:", err)
		os.Exit(1)
	}
}

func run() error {
	obj, err := bpf.OpenFile("open_names.bpf.o", nil)
	if err != nil {
		return err
	}
	defer obj.Close()

	if err := obj.Load(); err != nil {
		return err
	}

	prog := obj.Program("handle_openat")
	if prog == nil {
		return errors.New("no program named handle_openat in the object")
	}
	link, err := prog.AttachTracepoint("syscalls", "sys_enter_openat")
	if err != nil {
		return err
	}
	defer link.Destroy()

	for _, opens := range []struct {
		path  string
		times int
	}{{"/etc/hostname", 3}, {"/etc/hosts", 2}} {
		for range opens.times {
			f, err := os.Open(opens.path)
			if err != nil {
				return err
			}
			if err := f.Close(); err != nil {
				return err
			}
		}
	}

	counts := obj.Map("counts")
	if counts == nil {
		return errors.New("no map named counts in the object")
	}

	// Walk the hash map: an empty curKey asks for the first key, and each
	// key found is the curKey of the next call, until ENOENT.
	var curKey []byte
	nextKey := make([]byte, counts.KeySize())
	value := make([]byte, counts.ValueSize())
	for {
		err := counts.NextKey(curKey, nextKey)
		if errors.Is(err, unix.ENOENT) {
			break
		}
		if err != nil {
			return err
		}
		if err := counts.Lookup(nextKey, value, 0); err != nil {
			return err
		}

		// The key is the name padded with NUL bytes to 32 bytes.
		name, _, _ := bytes.Cut(nextKey, []byte{0})
		fmt.Printf("%4d  %s\n", binary.NativeEndian.Uint64(value), name)

		curKey = append(curKey[:0], nextKey...)
	}
	return nil
}
