// SPDX-License-Identifier: LGPL-2.1-only

// Command step06 attaches a tracepoint program to sys_enter_openat that
// records, per process name, how many opens it made and when the first and
// the last happened. It opens /etc/hostname and /etc/hosts three times, 100
// milliseconds apart, and prints every name in the map with its count and
// the time between its first and last open. Run it as root from this
// directory, after make in examples/.
package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/gobpfgo/gobpfgo/bpf"
	"golang.org/x/sys/unix"
)

// commStats mirrors struct comm_stats in comm_stats.bpf.c: three uint64
// fields in the same order, 24 bytes with no padding.
type commStats struct {
	Count   uint64
	FirstNs uint64
	LastNs  uint64
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "step06:", err)
		os.Exit(1)
	}
}

func run() error {
	obj, err := bpf.OpenFile("comm_stats.bpf.o", nil)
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

	// Three rounds 100 ms apart, so this process's first and last opens
	// are about 200 ms apart.
	for round := range 3 {
		if round > 0 {
			time.Sleep(100 * time.Millisecond)
		}
		for _, path := range []string{"/etc/hostname", "/etc/hosts"} {
			f, err := os.Open(path)
			if err != nil {
				return err
			}
			if err := f.Close(); err != nil {
				return err
			}
		}
	}

	stats := obj.Map("stats")
	if stats == nil {
		return errors.New("no map named stats in the object")
	}
	if want := binary.Size(commStats{}); int(stats.ValueSize()) != want {
		return fmt.Errorf("stats values are %d bytes, commStats is %d", stats.ValueSize(), want)
	}

	fmt.Printf("%-16s %5s %12s\n", "COMM", "OPENS", "SPAN (us)")
	var curKey []byte
	nextKey := make([]byte, stats.KeySize())
	value := make([]byte, stats.ValueSize())
	for {
		err := stats.NextKey(curKey, nextKey)
		if errors.Is(err, unix.ENOENT) {
			break
		}
		if err != nil {
			return err
		}
		if err := stats.Lookup(nextKey, value, 0); err != nil {
			return err
		}

		// The value is the C struct's bytes in the CPU's byte order.
		var s commStats
		if _, err := binary.Decode(value, binary.NativeEndian, &s); err != nil {
			return err
		}
		// The key is the name padded with NUL bytes to 16 bytes.
		comm, _, _ := bytes.Cut(nextKey, []byte{0})
		span := (s.LastNs - s.FirstNs) / 1000
		fmt.Printf("%-16s %5d %12d\n", comm, s.Count, span)

		curKey = append(curKey[:0], nextKey...)
	}
	return nil
}
