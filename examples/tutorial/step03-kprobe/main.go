// SPDX-License-Identifier: LGPL-2.1-only

// Command step03 attaches a kprobe and a kretprobe to the kernel function
// do_sys_openat2, opens a file that exists and one that does not, and
// prints the opens counted per file name and the number of failed opens.
// Run it as root from this directory, after make in examples/.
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

const (
	existing = "/etc/hostname"
	missing  = "/etc/gobpfgo-missing"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "step03:", err)
		os.Exit(1)
	}
}

func run() error {
	obj, err := bpf.OpenFile("open_kprobe.bpf.o", nil)
	if err != nil {
		return err
	}
	defer obj.Close()

	if err := obj.Load(); err != nil {
		return err
	}

	entry := obj.Program("kprobe_openat2")
	exit := obj.Program("kretprobe_openat2")
	if entry == nil || exit == nil {
		return errors.New("the object lacks kprobe_openat2 or kretprobe_openat2")
	}

	// false attaches at the function's entry, true at its return.
	entryLink, err := entry.AttachKprobe(false, "do_sys_openat2")
	if err != nil {
		return err
	}
	defer entryLink.Destroy()
	exitLink, err := exit.AttachKprobe(true, "do_sys_openat2")
	if err != nil {
		return err
	}
	defer exitLink.Destroy()

	f, err := os.Open(existing)
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if _, err := os.Open(missing); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("open %s: want ENOENT, got %v", missing, err)
	}

	counts := obj.Map("counts")
	failures := obj.Map("failures")
	if counts == nil || failures == nil {
		return errors.New("the object lacks the counts or failures map")
	}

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
		name, _, _ := bytes.Cut(nextKey, []byte{0})
		fmt.Printf("%4d  %s\n", binary.NativeEndian.Uint64(value), name)
		curKey = append(curKey[:0], nextKey...)
	}

	key := make([]byte, 4)
	if err := failures.Lookup(key, value, 0); err != nil {
		return err
	}
	fmt.Printf("failed opens: %d\n", binary.NativeEndian.Uint64(value))
	return nil
}
