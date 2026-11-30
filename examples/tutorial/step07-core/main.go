// SPDX-License-Identifier: LGPL-2.1-only

// Command step07 attaches an fentry program to do_sys_openat2 that reads
// the calling task's user ID through CO-RE and counts opens per user ID. It
// opens /etc/hostname three times as root and twice as user 65534, nobody,
// and prints every user ID in the map with its count. It needs a kernel
// built with BTF. Run it as root from this directory, after make in
// examples/.
package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"syscall"

	"github.com/gobpfgo/gobpfgo/bpf"
	"golang.org/x/sys/unix"
)

// nobody is the user ID of the unprivileged user nobody.
const nobody = 65534

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "step07:", err)
		os.Exit(1)
	}
}

func run() error {
	obj, err := bpf.OpenFile("open_uid.bpf.o", nil)
	if err != nil {
		return err
	}
	defer obj.Close()

	// The load applies the CO-RE relocations against the running
	// kernel's BTF, then loads the program.
	if err := obj.Load(); err != nil {
		return err
	}

	prog := obj.Program("count_uid")
	if prog == nil {
		return errors.New("no program named count_uid in the object")
	}
	link, err := prog.AttachTrace()
	if err != nil {
		return err
	}
	defer link.Destroy()

	// Three opens as root, then two as user 65534, nobody. Setresuid
	// changes the user IDs of every thread in the process. The saved user
	// ID stays 0, so the process can switch back to root to read the map.
	if err := openHostname(3); err != nil {
		return err
	}
	if err := syscall.Setresuid(nobody, nobody, 0); err != nil {
		return err
	}
	if err := openHostname(2); err != nil {
		return err
	}
	if err := syscall.Setresuid(0, 0, 0); err != nil {
		return err
	}

	counts := obj.Map("counts")
	if counts == nil {
		return errors.New("no map named counts in the object")
	}

	fmt.Printf("%10s %6s\n", "UID", "OPENS")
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
		// Both the key, a __u32, and the value, a __u64, are in the
		// CPU's byte order.
		uid := binary.NativeEndian.Uint32(nextKey)
		fmt.Printf("%10d %6d\n", uid, binary.NativeEndian.Uint64(value))
		curKey = append(curKey[:0], nextKey...)
	}
	return nil
}

// openHostname opens and closes /etc/hostname n times.
func openHostname(n int) error {
	for range n {
		f, err := os.Open("/etc/hostname")
		if err != nil {
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
	}
	return nil
}
