// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	"golang.org/x/sys/unix"
)

// The benchmarks in this file are the Go half of the suite in bench/:
// bench/bench.c times the same operations with C libbpf, on the same
// fixtures, map and program names, with the same warmup rule. Each benchmark
// runs benchWarmup(b.N) untimed iterations before it resets the timer, as
// bench.c does. The iteration counts come from -test.benchtime, which
// bench/Makefile sets to the counts bench.c uses; see bench/README.md. The
// benchmarks that need bpf() skip with its errno when the kernel refuses it.

const (
	benchKprobeObject = "../testdata/progs/kprobe.bpf.o"
	benchLinkAObject  = "../testdata/progs/link_a.bpf.o"
	benchLinkBObject  = "../testdata/progs/link_b.bpf.o"

	benchMapName  = "counts"
	benchProgName = "handle_open"
	benchDumpType = "task_struct"

	// benchKprobeFunc is the attach benchmark's target: a traceable kernel
	// function every kernel since 5.5 has on every architecture, which only
	// BPF_PROG_TEST_RUN of a tracing program calls, so the program never
	// runs while the benchmark attaches and detaches it.
	benchKprobeFunc = "bpf_fentry_test1"
)

// benchBTFPath is the BTF that the BTF benchmarks parse, dedup and dump:
// GOBPFGO_BENCH_BTF when set, as `bench btf <path>` takes it, and the kernel
// BTF otherwise.
func benchBTFPath() string {
	if path := os.Getenv("GOBPFGO_BENCH_BTF"); path != "" {
		return path
	}
	return "/sys/kernel/btf/vmlinux"
}

// benchWarmup is the number of untimed iterations before n timed ones: a
// tenth, at least one, the rule of bench.c's warmup_iters.
func benchWarmup(n int) int {
	return max(n/10, 1)
}

// benchFatal fails b with err. When root is set and the kernel refused bpf()
// with EPERM or EACCES, it skips b with the errno instead, as bench.c prints
// it.
func benchFatal(b *testing.B, root bool, err error) {
	b.Helper()

	var errno unix.Errno
	if root && errors.As(err, &errno) && (errno == unix.EPERM || errno == unix.EACCES) {
		b.Skipf("bpf() not permitted: errno %d (%s): %v", int(errno), unix.ErrnoName(errno), err)
	}
	b.Fatal(err)
}

// benchRun runs op benchWarmup(b.N) times, resets the timer and runs it b.N
// times, reporting allocations. root marks an op that needs bpf().
func benchRun(b *testing.B, root bool, op func() error) {
	b.Helper()

	for range benchWarmup(b.N) {
		if err := op(); err != nil {
			benchFatal(b, root, err)
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if err := op(); err != nil {
			benchFatal(b, root, err)
		}
	}
}

// benchFileSize returns the summed sizes of paths, for b.SetBytes.
func benchFileSize(b *testing.B, paths ...string) int64 {
	b.Helper()

	var size int64
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			b.Fatal(err)
		}
		size += info.Size()
	}
	return size
}

// benchLoad opens and loads path for the rest of b, skipping b when bpf() is
// not permitted.
func benchLoad(b *testing.B, path string) *BpfObject {
	b.Helper()

	obj, err := BpfObjectOpenFile(path, nil)
	if err != nil {
		b.Fatal(err)
	}
	if err := BpfObjectLoad(obj); err != nil {
		BpfObjectClose(obj)
		benchFatal(b, true, err)
	}
	b.Cleanup(func() { BpfObjectClose(obj) })
	return obj
}

// BenchmarkObjectOpen opens and closes kprobe.bpf.o, as `bench open` does.
func BenchmarkObjectOpen(b *testing.B) {
	b.SetBytes(benchFileSize(b, benchKprobeObject))
	benchRun(b, false, func() error {
		obj, err := BpfObjectOpenFile(benchKprobeObject, nil)
		if err != nil {
			return err
		}
		BpfObjectClose(obj)
		return nil
	})
}

// BenchmarkObjectLoad opens, loads and closes kprobe.bpf.o, as `bench load`
// does. It needs bpf().
func BenchmarkObjectLoad(b *testing.B) {
	benchRun(b, true, func() error {
		obj, err := BpfObjectOpenFile(benchKprobeObject, nil)
		if err != nil {
			return err
		}
		err = BpfObjectLoad(obj)
		BpfObjectClose(obj)
		return err
	})
}

// benchCountsMap loads kprobe.bpf.o and returns its counts map with the key
// 0 and a value buffer holding 1.
func benchCountsMap(b *testing.B) (*BpfMap, []byte, []byte) {
	b.Helper()

	obj := benchLoad(b, benchKprobeObject)
	m := BpfObjectFindMapByName(obj, benchMapName)
	if m == nil {
		b.Fatalf("map %s not found in %s", benchMapName, benchKprobeObject)
	}
	key := make([]byte, 4)
	value := make([]byte, 8)
	binary.NativeEndian.PutUint64(value, 1)
	return m, key, value
}

// BenchmarkMapLookupElem looks up key 0 of kprobe.bpf.o's counts array, as
// the map-lookup line of `bench map` does. It needs bpf().
func BenchmarkMapLookupElem(b *testing.B) {
	m, key, value := benchCountsMap(b)
	b.SetBytes(int64(len(value)))
	benchRun(b, true, func() error {
		return BpfMapLookupElem(m, key, value, 0)
	})
}

// BenchmarkMapUpdateElem writes 1 to key 0 of kprobe.bpf.o's counts array, as
// the map-update line of `bench map` does. It needs bpf().
func BenchmarkMapUpdateElem(b *testing.B) {
	m, key, value := benchCountsMap(b)
	b.SetBytes(int64(len(value)))
	benchRun(b, true, func() error {
		return BpfMapUpdateElem(m, key, value, BPF_ANY)
	})
}

// BenchmarkBtfParse parses and frees benchBTFPath, as the btf-parse line of
// `bench btf` does. It reports the heap one parsed table keeps alive.
func BenchmarkBtfParse(b *testing.B) {
	path := benchBTFPath()
	b.SetBytes(benchFileSize(b, path))
	benchRun(b, false, func() error {
		table, err := BtfParse(path)
		if err != nil {
			return err
		}
		BtfFree(table)
		return nil
	})
	b.ReportMetric(float64(benchLiveHeap(b, func() (*Btf, error) { return BtfParse(path) })), "live-B")
}

// BenchmarkBtfParseAccess parses benchBTFPath, reads it with benchAccess and
// frees it, as the btf-parse-access line of `bench btf` does. It reports
// what benchAccess read, which bench.c prints on stderr, and the heap one
// table keeps alive after the access.
func BenchmarkBtfParseAccess(b *testing.B) {
	path := benchBTFPath()
	b.SetBytes(benchFileSize(b, path))

	var sum benchAccessSum
	parseAccess := func() (*Btf, error) {
		table, err := BtfParse(path)
		if err != nil {
			return nil, err
		}
		sum, err = benchAccess(table)
		return table, err
	}
	benchRun(b, false, func() error {
		table, err := parseAccess()
		BtfFree(table)
		return err
	})
	live := benchLiveHeap(b, parseAccess)
	b.ReportMetric(float64(sum.names), "name-bytes")
	b.ReportMetric(float64(sum.sizes), "size-sum")
	b.ReportMetric(float64(sum.found), "found")
	b.ReportMetric(float64(live), "live-B")
}

// benchAccessStride is the distance between the type IDs benchAccess reads,
// BTF_ACCESS_STRIDE in bench.c.
const benchAccessStride = 16

// benchAccessSum is what one benchAccess call read: the bytes of the names
// of the types it looked up, the sum of their sizes, and how many of its two
// lookups by name found a type.
type benchAccessSum struct {
	names, sizes uint64
	found        int
}

// benchAccess reads table the way btf_parse_access_op in bench.c does: the
// type count, every benchAccessStride-th type from ID 1 with its name and,
// for a kind that has a size, the size SizeOf resolves, and two lookups by
// name and kind, benchDumpType as a struct and benchKprobeFunc as a function.
func benchAccess(table *Btf) (benchAccessSum, error) {
	var sum benchAccessSum
	spec := table.spec
	n := uint32(BtfTypeCnt(table))
	for id := uint32(1); id < n; id += benchAccessStride {
		t, err := spec.TypeByID(id)
		if err != nil {
			return sum, err
		}
		sum.names += uint64(len(t.Name))
		if !benchSizedKind(t.Kind) {
			continue
		}
		if size, err := spec.SizeOf(id); err == nil {
			sum.sizes += uint64(size)
		}
	}
	for _, find := range []struct {
		name string
		kind btf.Kind
	}{{benchDumpType, btf.KindStruct}, {benchKprobeFunc, btf.KindFunc}} {
		if spec.Find(find.name, find.kind) != nil {
			sum.found++
		}
	}
	return sum, nil
}

// benchSizedKind reports whether benchAccess asks for the size of a type of
// kind: the kinds that have a size, and the modifiers and arrays that lead
// to one.
func benchSizedKind(kind btf.Kind) bool {
	switch kind {
	case btf.KindInt, btf.KindPtr, btf.KindArray, btf.KindStruct, btf.KindUnion, btf.KindEnum,
		btf.KindEnum64, btf.KindFloat, btf.KindTypedef, btf.KindVolatile, btf.KindConst,
		btf.KindRestrict, btf.KindTypeTag:
		return true
	}
	return false
}

// benchLiveHeap returns the heap bytes that the table op returns keeps
// alive: the heap in use after a collection, op and another collection,
// less the heap in use after the first collection. It stops b's timer.
func benchLiveHeap(b *testing.B, op func() (*Btf, error)) uint64 {
	b.Helper()
	b.StopTimer()

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	table, err := op()
	if err != nil {
		b.Fatal(err)
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(table)
	BtfFree(table)
	if after.HeapAlloc < before.HeapAlloc {
		return 0
	}
	return after.HeapAlloc - before.HeapAlloc
}

// BenchmarkBtfDedup dedups benchBTFPath, as the btf-dedup line of `bench btf`
// does: every iteration parses the BTF with the timer stopped and times only
// Spec.Dedup, the core of btf__dedup. It reports the type count after dedup,
// which bench.c prints on stderr.
func BenchmarkBtfDedup(b *testing.B) {
	path := benchBTFPath()
	b.SetBytes(benchFileSize(b, path))

	var types int
	dedup := func() {
		table, err := BtfParse(path)
		if err != nil {
			b.Fatal(err)
		}
		b.StartTimer()
		_, err = table.spec.Dedup(nil)
		b.StopTimer()
		if err != nil {
			b.Fatal(err)
		}
		types = BtfTypeCnt(table)
		BtfFree(table)
	}

	b.StopTimer()
	for range benchWarmup(b.N) {
		dedup()
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		dedup()
	}
	b.ReportMetric(float64(types), "types")
}

// BenchmarkLinker links link_a.bpf.o and link_b.bpf.o into a temporary file
// and removes it, as `bench linker` does.
func BenchmarkLinker(b *testing.B) {
	out := filepath.Join(b.TempDir(), "linked.bpf.o")
	b.SetBytes(benchFileSize(b, benchLinkAObject, benchLinkBObject))
	benchRun(b, false, func() error {
		l, err := BpfLinkerNew(out, nil)
		if err != nil {
			return err
		}
		for _, input := range []string{benchLinkAObject, benchLinkBObject} {
			if err == nil {
				err = BpfLinkerAddFile(l, input, nil)
			}
		}
		if err == nil {
			err = BpfLinkerFinalize(l)
		}
		BpfLinkerFree(l)
		if uerr := unix.Unlink(out); uerr != nil && err == nil {
			err = uerr
		}
		return err
	})
}

// BenchmarkKprobeAttach attaches kprobe.bpf.o's handle_open to
// benchKprobeFunc in the default mode and destroys the link, as `bench
// attach` does. The open, load and program lookup are setup and run once,
// untimed; the warmup also runs the one-time perf link probe. ns/op is the
// whole iteration, and the create-ns/op and destroy-ns/op metrics are its
// halves, BpfProgramAttachKprobe and BpfLinkDestroy, which bench.c prints as
// attach-create and attach-destroy. It needs bpf().
func BenchmarkKprobeAttach(b *testing.B) {
	obj := benchLoad(b, benchKprobeObject)
	prog := BpfObjectFindProgramByName(obj, benchProgName)
	if prog == nil {
		b.Fatalf("program %s not found in %s", benchProgName, benchKprobeObject)
	}

	var create, destroy time.Duration
	attachDetach := func() {
		start := time.Now()
		link, err := BpfProgramAttachKprobe(prog, false, benchKprobeFunc)
		created := time.Now()
		if err != nil {
			benchFatal(b, true, err)
		}
		BpfLinkDestroy(link)
		create += created.Sub(start)
		destroy += time.Since(created)
	}

	for range benchWarmup(b.N) {
		attachDetach()
	}
	create, destroy = 0, 0
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		attachDetach()
	}
	b.ReportMetric(float64(create.Nanoseconds())/float64(b.N), "create-ns/op")
	b.ReportMetric(float64(destroy.Nanoseconds())/float64(b.N), "destroy-ns/op")
}

// BenchmarkBtfDump dumps task_struct and the types it depends on from
// benchBTFPath with a new dumper per iteration, or every type when the BTF
// has no task_struct, as `bench dump` does. The printf callback formats into
// a reused buffer, as bench.c's does. It reports the dump size, which bench.c
// prints on stderr.
func BenchmarkBtfDump(b *testing.B) {
	table, err := BtfParse(benchBTFPath())
	if err != nil {
		b.Fatal(err)
	}
	var id uint32
	if t := table.spec.Find(benchDumpType, btf.KindStruct); t != nil {
		id = t.ID
	}

	var out []byte
	printf := func(format string, args ...any) {
		out = fmt.Appendf(out, format, args...)
	}
	benchRun(b, false, func() error {
		out = out[:0]
		d, err := BtfDumpNew(table, printf, nil)
		if err != nil {
			return err
		}
		if id != 0 {
			err = BtfDumpDumpType(d, id)
		} else {
			for i := 1; i < BtfTypeCnt(table) && err == nil; i++ {
				err = BtfDumpDumpType(d, uint32(i))
			}
		}
		BtfDumpFree(d)
		return err
	})
	b.ReportMetric(float64(len(out)), "dump-bytes")
}
