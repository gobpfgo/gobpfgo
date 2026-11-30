// SPDX-License-Identifier: LGPL-2.1-only

// Command step05 writes its own process ID into the config map of a
// tracepoint program that counts openat calls per file name, so the
// program counts only this process. It opens /etc/hostname three times and
// /etc/hosts twice, reads one count, lists the counts map, deletes one
// entry and lists the map again. Run it as root from this directory, after
// make in examples/.
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"

	"github.com/gobpfgo/gobpfgo/bpf"
	"github.com/gobpfgo/gobpfgo/libbpf"
	"golang.org/x/sys/unix"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "step05:", err)
		os.Exit(1)
	}
}

func run() error {
	obj, err := bpf.OpenFile("open_filter.bpf.o", nil)
	if err != nil {
		return err
	}
	defer obj.Close()

	// Load creates the maps; before it, they have no kernel side to write.
	if err := obj.Load(); err != nil {
		return err
	}

	config := obj.Map("config")
	counts := obj.Map("counts")
	if config == nil || counts == nil {
		return errors.New("the object lacks the config or counts map")
	}

	// Slot 0 of config gets this process's ID. Key and value are __u32,
	// so both are 4 bytes in the host's byte order.
	pid := uint32(os.Getpid())
	configKey := binary.NativeEndian.AppendUint32(nil, 0)
	configValue := binary.NativeEndian.AppendUint32(nil, pid)
	if err := config.Update(configKey, configValue, libbpf.BPF_ANY); err != nil {
		return err
	}
	fmt.Printf("config: key % x, value % x (pid %d)\n", configKey, configValue, pid)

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

	// A counts key is the file name followed by NUL bytes, 32 bytes in all.
	value := make([]byte, counts.ValueSize())
	key := nameKey(counts, "/etc/hostname")
	if err := counts.Lookup(key, value, 0); err != nil {
		return err
	}
	fmt.Printf("/etc/hostname: %d\n", binary.NativeEndian.Uint64(value))

	fmt.Println("counts:")
	if err := dump(counts); err != nil {
		return err
	}

	key = nameKey(counts, "/etc/hosts")
	if err := counts.Delete(key, 0); err != nil {
		return err
	}
	fmt.Printf("deleted key:\n%s", hex.Dump(key))

	fmt.Println("counts after the delete:")
	return dump(counts)
}

// nameKey returns the counts key for name: KeySize bytes, NUL-padded.
func nameKey(counts *bpf.Map, name string) []byte {
	key := make([]byte, counts.KeySize())
	copy(key, name)
	return key
}

// dump prints every element of counts, walking the keys with NextKey.
func dump(counts *bpf.Map) error {
	var curKey []byte
	nextKey := make([]byte, counts.KeySize())
	value := make([]byte, counts.ValueSize())
	for {
		err := counts.NextKey(curKey, nextKey)
		if errors.Is(err, unix.ENOENT) {
			return nil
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
}
