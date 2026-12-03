// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

// Command step10 reads a tracepoint program's maps and ring buffer through
// gobpfgo's typed layer. The program counts opens per process name in a
// hash map, counts this process's opens per CPU, and sends a record for
// each of them through a ring buffer. The Go side decodes the records into
// a struct from a typed channel, reads its own entry from the hash map and
// through a state cache, sums the per-CPU counts, and lists the busiest
// process names. Run it as root from this directory, after make in
// examples/.
package main

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/gobpfgo/gobpfgo/bpf"
	"github.com/gobpfgo/gobpfgo/bpf/typed"
)

// config is the program's .rodata: one const volatile __u32.
type config struct {
	TargetTGID uint32 `bpf:"name=target_tgid"`
}

// commKey is the stats key, a char[16] process name. A string with
// type=string,size=16 is NUL-padded on encode and cut at the NUL on
// decode, and the struct is comparable, so it can key the cache.
type commKey struct {
	Name string `bpf:"type=string,size=16"`
}

// commStats is struct comm_stats. The program keeps first_ns and changes
// count and last_ns, which are tagged volatile.
type commStats struct {
	Count uint64        `bpf:"volatile"`
	First time.Duration `bpf:"name=first_ns"`
	Last  time.Duration `bpf:"name=last_ns,volatile"`
}

// event is struct event: the compiler's 4 bytes of padding before flags
// are a blank field, and the times since boot are durations.
type event struct {
	Uptime   time.Duration `bpf:"name=boot_ns"`
	PID      uint32
	UID      uint32
	DirFD    int32 `bpf:"name=dfd"`
	_        [4]byte
	Flags    uint64
	Comm     string `bpf:"type=string,size=16"`
	Filename string `bpf:"type=string,size=32"`
}

// files are the paths this process opens while the program is attached.
var files = []string{"/etc/hostname", "/etc/hosts", "/etc/passwd"}

// cacheTTL is how long the state cache serves a snapshot before a Get
// reads the map again.
const cacheTTL = 200 * time.Millisecond

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "step10:", err)
		os.Exit(1)
	}
}

func run() error {
	// Read the process name before the program counts opens.
	self, err := processName()
	if err != nil {
		return err
	}

	obj, err := bpf.OpenFile("open_typed.bpf.o", nil)
	if err != nil {
		return err
	}
	defer obj.Close()

	if err := setConfig(obj, config{TargetTGID: uint32(os.Getpid())}); err != nil {
		return err
	}
	if err := obj.Load(); err != nil {
		return err
	}

	// The typed views check K and V against each map's key and value
	// sizes before any access.
	stats, err := typed.NewMap[commKey, commStats](obj.Map("stats"))
	if err != nil {
		return err
	}
	opens, err := typed.NewPerCPUMap[uint32, uint64](obj.Map("opens"))
	if err != nil {
		return err
	}
	// A nil DecodeFunc decodes each record with event's codec.
	events, err := typed.NewRingBuffer[event](obj.Map("events"), nil, nil)
	if err != nil {
		return err
	}
	// Close stops both goroutines and releases the reader before the
	// object closes; deferred calls run last-in first-out.
	defer events.Close()
	cached, err := typed.NewCached(stats, &typed.CachedOpts{TTL: cacheTTL})
	if err != nil {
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

	if err := openFiles(); err != nil {
		return err
	}
	if err := printEvents(events); err != nil {
		return err
	}
	if err := printStats(stats, cached, self); err != nil {
		return err
	}
	if err := printPerCPU(opens); err != nil {
		return err
	}
	return printTop(stats, 3)
}

// setConfig encodes c with its codec and makes it the .rodata the load
// writes.
func setConfig(obj *bpf.Object, c config) error {
	codec, err := typed.NewCodec[config]()
	if err != nil {
		return err
	}
	buf := make([]byte, codec.Size())
	if err := codec.Marshal(buf, &c); err != nil {
		return err
	}
	return obj.Map(".rodata").SetInitialValue(buf)
}

// printEvents prints the decoded record of each file until all have
// arrived, or fails after 5 seconds. Times are in microseconds after the
// first record.
func printEvents(events *typed.RingBuffer[event]) error {
	fmt.Printf("%8s %7s %4s %4s %8s  %-15s  %s\n", "+TIME us", "PID", "UID", "DFD", "FLAGS", "COMM", "FILE")
	want := len(files)
	var first time.Duration
	timeout := time.After(5 * time.Second)
	for want > 0 {
		select {
		case e, ok := <-events.Events():
			if !ok {
				return fmt.Errorf("event stream stopped: %w", events.Err())
			}
			if first == 0 {
				first = e.Uptime
			}
			fmt.Printf("%8d %7d %4d %4d %#8o  %-15s  %s\n",
				(e.Uptime - first).Microseconds(), e.PID, e.UID, e.DirFD, e.Flags, e.Comm, e.Filename)
			if slices.Contains(files, e.Filename) {
				want--
			}
		case <-timeout:
			return fmt.Errorf("%d events missing after 5 s", want)
		}
	}
	fmt.Printf("decode errors %d, dropped %d\n\n", events.DecodeErrors(), events.DroppedByChannel())
	return nil
}

// printStats reads this process's entry from the map, then through the
// cache: a second Get within the TTL serves the same snapshot, and one
// after it reads the map again.
func printStats(stats *typed.Map[commKey, commStats], cached *typed.Cached[commKey, commStats], self commKey) error {
	s, err := stats.Lookup(self)
	if err != nil {
		return err
	}
	fmt.Printf("map:    %s opened %d files in %v\n", self.Name, s.Count, s.Last-s.First)

	first, err := cached.Get(self)
	if err != nil {
		return err
	}
	if err := openFiles(); err != nil {
		return err
	}
	again, err := cached.Get(self)
	if err != nil {
		return err
	}
	time.Sleep(cacheTTL)
	later, err := cached.Get(self)
	if err != nil {
		return err
	}
	fmt.Printf("cache:  count %d, after %d more opens %d (same snapshot: %t), after the TTL %d (stale: %t)\n",
		first.Value.Count, len(files), again.Value.Count, again == first, later.Value.Count, later.Stale)
	fmt.Printf("cache:  refreshed %v after the first read\n\n", later.LoadedAt.Sub(first.LoadedAt).Truncate(time.Millisecond))
	return nil
}

// printPerCPU sums the per-CPU counts of this process's opens.
func printPerCPU(opens *typed.PerCPUMap[uint32, uint64]) error {
	counts, err := opens.Lookup(0)
	if err != nil {
		return err
	}
	var total uint64
	var busy []string
	for cpu, n := range counts {
		total += n
		if n > 0 {
			busy = append(busy, fmt.Sprintf("CPU %d: %d", cpu, n))
		}
	}
	fmt.Printf("per-CPU: %d opens on %d possible CPUs (%s)\n\n", total, opens.PossibleCPUs(), strings.Join(busy, ", "))
	return nil
}

// printTop prints the n process names with the most opens. Keys walks the
// map; an entry deleted since the walk is skipped.
func printTop(stats *typed.Map[commKey, commStats], n int) error {
	keys, err := stats.Keys()
	if err != nil {
		return err
	}
	type row struct {
		name  string
		count uint64
	}
	var rows []row
	for _, k := range keys {
		s, err := stats.Lookup(k)
		if err != nil {
			continue
		}
		rows = append(rows, row{k.Name, s.Count})
	}
	slices.SortFunc(rows, func(a, b row) int { return cmp.Compare(b.count, a.count) })
	fmt.Printf("%d process names, the busiest:\n", len(rows))
	for _, r := range rows[:min(n, len(rows))] {
		fmt.Printf("  %-16s %6d\n", r.name, r.count)
	}
	return nil
}

// openFiles opens and closes each file once.
func openFiles() error {
	for _, path := range files {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
	}
	return nil
}

// processName returns this process's name as the kernel's comm holds it.
func processName() (commKey, error) {
	data, err := os.ReadFile("/proc/self/comm")
	if err != nil {
		return commKey{}, err
	}
	return commKey{Name: strings.TrimSuffix(string(data), "\n")}, nil
}
