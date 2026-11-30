// SPDX-License-Identifier: LGPL-2.1-only

// Command step08 attaches two tracepoint programs to sys_enter_openat that
// send a record for each open made by this process: one through a ring
// buffer, the other through a perf buffer. It opens three files, polls both
// readers until each has delivered three records, and prints them. Run it as
// root from this directory, after make in examples/.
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

// event mirrors struct event in open_events.bpf.c: 72 bytes, no padding.
type event struct {
	TsNs     uint64
	Pid      uint32
	Tid      uint32
	UID      uint32
	GID      uint32
	Comm     [16]byte
	Filename [32]byte
}

// record is one record as a reader delivered it: the CPU it came from, -1
// for the ring buffer, which does not say, and a copy of its bytes.
type record struct {
	reader string
	cpu    int
	data   []byte
}

// files are the paths this process opens while the programs are attached.
var files = []string{"/etc/hostname", "/etc/hosts", "/etc/passwd"}

// perfPages is the size of each CPU's perf ring in pages, a power of two.
const perfPages = 8

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "step08:", err)
		os.Exit(1)
	}
}

func run() error {
	obj, err := bpf.OpenFile("open_events.bpf.o", nil)
	if err != nil {
		return err
	}
	defer obj.Close()

	// target_tgid is the only .rodata variable, at offset 0. Setting it
	// before the load limits both programs to this process.
	pid := binary.NativeEndian.AppendUint32(nil, uint32(os.Getpid()))
	if err := obj.Map(".rodata").SetInitialValue(pid); err != nil {
		return err
	}
	if err := obj.Load(); err != nil {
		return err
	}

	// The callbacks run on the goroutine that calls Poll, this one, so the
	// slices need no lock. data aliases the ring: once the callback
	// returns, the reader hands those bytes back to the kernel for later
	// records, so each callback keeps a copy.
	var ringRecords, perfRecords []record
	var lost uint64

	ring, err := bpf.NewRingBuffer(obj.Map("events"), func(data []byte) int {
		ringRecords = append(ringRecords, record{"ring", -1, bytes.Clone(data)})
		return 0 // a negative value would stop Poll with that errno
	})
	if err != nil {
		return err
	}
	defer ring.Close()

	perf, err := bpf.NewPerfBuffer(obj.Map("perf_events"), perfPages,
		func(cpu int, data []byte) {
			perfRecords = append(perfRecords, record{"perf", cpu, bytes.Clone(data)})
		},
		func(cpu int, count uint64) {
			lost += count
		},
		nil)
	if err != nil {
		return err
	}
	// Close removes the perf events from the map through the map's
	// descriptor, which the Object owns, so it must run before obj.Close.
	// Deferred calls run last-in first-out, so it does.
	defer perf.Close()

	// The links are deferred last, so they are destroyed first: the
	// programs stop writing before the readers go away.
	for _, name := range []string{"ring_openat", "perf_openat"} {
		prog := obj.Program(name)
		if prog == nil {
			return fmt.Errorf("no program named %s in the object", name)
		}
		link, err := prog.AttachTracepoint("syscalls", "sys_enter_openat")
		if err != nil {
			return err
		}
		defer link.Destroy()
	}

	for _, path := range files {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
	}

	// One record per file from each program. The ring program, attached
	// first, also sees the second attach, which opens a tracefs file to
	// read the tracepoint's ID: one more open by this process.
	wantRing, wantPerf := len(files)+1, len(files)
	deadline := time.Now().Add(5 * time.Second)
	for len(ringRecords) < wantRing || len(perfRecords) < wantPerf {
		if time.Now().After(deadline) {
			return fmt.Errorf("got %d ring and %d perf records, want %d and %d",
				len(ringRecords), len(perfRecords), wantRing, wantPerf)
		}
		// Each Poll waits up to 100 ms for records and hands them to its
		// callback. A signal, such as the one the Go runtime sends to
		// preempt a goroutine, interrupts the wait with EINTR.
		if _, err := ring.Poll(100); err != nil && !errors.Is(err, unix.EINTR) {
			return err
		}
		if _, err := perf.Poll(100); err != nil && !errors.Is(err, unix.EINTR) {
			return err
		}
	}

	return printRecords(append(ringRecords, perfRecords...), lost)
}

// printRecords decodes and prints the records, with times relative to the
// earliest one, and the number of records the perf buffer lost.
func printRecords(records []record, lost uint64) error {
	events := make([]event, len(records))
	for i, r := range records {
		// A perf record can be longer than the struct: the kernel pads it
		// to a multiple of 8 bytes. Decode reads the first 72 bytes.
		if _, err := binary.Decode(r.data, binary.NativeEndian, &events[i]); err != nil {
			return err
		}
	}
	first := events[0].TsNs
	for _, e := range events {
		first = min(first, e.TsNs)
	}

	fmt.Printf("%-6s %3s %8s %7s %7s %4s %4s %4s  %-15s  %s\n",
		"READER", "CPU", "+TIME us", "PID", "TID", "UID", "GID", "SIZE", "COMM", "FILE")
	for i, e := range events {
		cpu := "-"
		if records[i].cpu >= 0 {
			cpu = fmt.Sprint(records[i].cpu)
		}
		comm, _, _ := bytes.Cut(e.Comm[:], []byte{0})
		name, _, _ := bytes.Cut(e.Filename[:], []byte{0})
		fmt.Printf("%-6s %3s %8d %7d %7d %4d %4d %4d  %-15s  %s\n",
			records[i].reader, cpu, (e.TsNs-first)/1000, e.Pid, e.Tid, e.UID, e.GID,
			len(records[i].data), comm, name)
	}
	fmt.Printf("perf records lost: %d\n", lost)
	return nil
}
