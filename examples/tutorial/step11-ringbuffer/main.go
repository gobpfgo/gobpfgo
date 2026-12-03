// SPDX-License-Identifier: LGPL-2.1-only

// Command step11 is the minimal ring buffer example of the manual. It
// attaches a tracepoint program to sys_enter_openat that reserves one record
// per open and submits it to a ring buffer, opens one file, and reads the
// record for that open from the ring through bpf/stream. Run it as root from
// this directory, after make in examples/.
package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/gobpfgo/gobpfgo/bpf"
	bpfstream "github.com/gobpfgo/gobpfgo/bpf/stream"
)

// path is the file this process opens while the program is attached.
const path = "/etc/hostname"

// event mirrors struct event in open_ring.bpf.c: 36 bytes, no padding.
type event struct {
	Pid      uint32
	Filename [32]byte
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "step11:", err)
		os.Exit(1)
	}
}

func run() error {
	obj, err := bpf.OpenFile("open_ring.bpf.o", nil)
	if err != nil {
		return err
	}
	defer obj.Close()

	if err := obj.Load(); err != nil {
		return err
	}

	prog := obj.Program("ring_openat")
	if prog == nil {
		return errors.New("no program named ring_openat in the object")
	}
	link, err := prog.AttachTracepoint("syscalls", "sys_enter_openat")
	if err != nil {
		return err
	}
	defer link.Destroy()

	// The stream owns a goroutine that polls the ring and sends a copy of
	// each record on a bounded channel. It is closed before the Object, so
	// its deferred Close must be registered after the Object's.
	events, err := bpfstream.NewRingBuffer(obj.Map("events"), nil)
	if err != nil {
		return err
	}
	defer events.Close()

	// The open this process makes while the program is attached. Opening
	// the name is what the tracepoint sees, so the read result is not used.
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}

	// Every process that opens a file on the machine sends a record, so
	// wait for the record of the name this process opened. The deadline
	// keeps the example from hanging when the record never arrives.
	deadline := time.After(5 * time.Second)
	for {
		select {
		case data, ok := <-events.Events():
			if !ok {
				return events.Err()
			}
			var e event
			if _, err := binary.Decode(data, binary.NativeEndian, &e); err != nil {
				return err
			}
			// The name is NUL-terminated, or fills all 32 bytes.
			name, _, _ := bytes.Cut(e.Filename[:], []byte{0})
			if string(name) != path {
				continue
			}
			fmt.Printf("open: pid %d %s\n", e.Pid, name)
			return events.Err()
		case <-deadline:
			return fmt.Errorf("no record for %s within 5s", path)
		}
	}
}
