<p align="center">
  <img src="docs/gobpfgo.png" alt="gobpfgo" width="120">
</p>

<h1 align="center">gobpfgo</h1>

<p align="center"><strong>libbpf, ported to pure Go.</strong><br>Load, attach and manage eBPF programs from Go, with no cgo, no <code>unsafe</code> and no C toolchain.</p>

<p align="center"><a href="https://gobpfgo.com"><strong>The manual:</strong> https://gobpfgo.com</a></p>

<p align="center">
  <a href="https://github.com/gobpfgo/gobpfgo/actions/workflows/ci.yml"><img src="https://github.com/gobpfgo/gobpfgo/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://pkg.go.dev/github.com/gobpfgo/gobpfgo"><img src="https://pkg.go.dev/badge/github.com/gobpfgo/gobpfgo.svg" alt="Go Reference"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-LGPL--2.1--only-blue" alt="License: LGPL-2.1-only"></a>
  <a href="go.mod"><img src="https://img.shields.io/badge/go-1.27-00ADD8?logo=go&logoColor=white" alt="Go 1.27"></a>
</p>

<!-- anchors-ok: BSD-2 LGPL-2.1-only LGPL-2 bpf/cache bpf/stream bpf/typed | SPDX and license identifiers and package paths, not citations -->

Your BPF programs stay in C and compile with clang, exactly as they do today. gobpfgo opens them, relocates them, creates their maps and attaches them from Go, so `CGO_ENABLED=0 GOARCH=arm64 go build` gives you one static binary that runs them, on amd64 and arm64, with the Go toolchain as the only build dependency. If you have ever cross-compiled a cgo program that links libbpf, libelf and zlib, that sentence is the whole pitch.

gobpfgo is a port of libbpf to pure Go, close to 1:1 in API and behavior. It follows libbpf 1.9 development at the pinned [`cd87fc1`](https://github.com/libbpf/libbpf/commit/cd87fc1534600d92aaaad4b8bc086d0b3b2da4f5) commit, and a C oracle checks the port against the real library on six kernels from 5.10 to 7.4-rc4.

## Try it

```
go get github.com/gobpfgo/gobpfgo@latest
```

Write the program in C, as usual, and compile it. [`testdata/progs/kprobe.bpf.c`](testdata/progs/kprobe.bpf.c) counts `do_sys_openat2` calls in a map:

```
clang -O2 -g -target bpf -c kprobe.bpf.c -o kprobe.bpf.o
```

Then load and attach it. The manual's [first program](https://gobpfgo.com/start/first-program/) walks through the same steps:

```go
package main

import (
	"log"
	"time"

	"github.com/gobpfgo/gobpfgo/libbpf"
)

func main() {
	obj, err := libbpf.BpfObjectOpenFile("kprobe.bpf.o", nil)
	if err != nil {
		log.Fatal(err)
	}
	defer libbpf.BpfObjectClose(obj)

	if err := libbpf.BpfObjectLoad(obj); err != nil {
		log.Fatal(err)
	}

	prog := libbpf.BpfObjectFindProgramByName(obj, "handle_open")
	if prog == nil {
		log.Fatal("no program handle_open")
	}

	link, err := libbpf.BpfProgramAttachKprobe(prog, false, "do_sys_openat2")
	if err != nil {
		log.Fatal(err)
	}
	defer libbpf.BpfLinkDestroy(link)

	// The program now runs on every do_sys_openat2 call.
	time.Sleep(10 * time.Second)
}
```

Loading and attaching need root, or `CAP_BPF` and `CAP_PERFMON`. Errors are `*libbpf.Error` values that keep the kernel errno, so `errors.Is(err, unix.EPERM)` works.

From the concepts to hooks, maps, CO-RE, buffers and production, [the manual](https://gobpfgo.com/) is the long-form guide. The stable release is `v0.2.0`; `@main` is the development channel and resolves to a pseudo-version of the latest commit. gobpfgo is pre-1.0, so a minor release may change the API and patch releases are fixes: see [CHANGELOG.md](CHANGELOG.md) and [RELEASING.md](RELEASING.md).

## Why gobpfgo

- **No C in your build.** A cgo wrapper around libbpf brings a C toolchain, libbpf and its libelf and zlib dependencies into every build, and a cross toolchain into every cross-compile. With gobpfgo, `go build` is the whole build, for amd64 and arm64 alike.
- **libbpf's behavior, checked against libbpf.** The same section names, load steps, CO-RE relocations, BTF handling and errnos. A C oracle linked against the pinned libbpf runs the same fixtures, and the Go tests must match its output, from relocated instructions and linked BTF bytes to attach errnos.
- **libbpf's API, in Go.** If you know libbpf, or are porting a C loader, the calls map nearly one to one: `bpf_object__open_file` is `BpfObjectOpenFile`, `bpf_program__attach_kprobe` is `BpfProgramAttachKprobe`. A C loader ports across almost call for call.
- **A `bpf` package for when you want Go.** A thin layer on top adds object methods with explicit lifetimes, typed maps and buffer records over a packed codec with struct tags, and a read-through cache for map state.

## Not cilium/ebpf

[cilium/ebpf](https://github.com/cilium/ebpf) is a mature, independent Go library with its own high-level API. It is not a libbpf port, so its shape and coverage are its own, and for most new Go eBPF work it is the default choice. Pick gobpfgo when you want libbpf's API and libbpf's behavior without C, or when you are moving a C loader across. The manual compares [cilium/ebpf, libbpfgo and gobpfgo](https://gobpfgo.com/reference/comparison/), including where gobpfgo is behind.

## What it covers

- **Objects:** open, load and close; ELF and BTF parsing; CO-RE relocations; BTF-defined maps, global data, `.kconfig`, `.ksyms`, per-CPU and arena data; struct_ops maps; the static linker with exact BTF output; BTF dedup; type and typed-data dumps.
- **Attach:** kprobe and ksyscall, uprobe, their multi and session forms, tracepoint, raw tracepoint, fentry, fexit, LSM, iter, freplace, tracing multi, cgroup, network namespace, XDP, sockmap, tcx, netkit and netfilter, with link pinning and automatic attach from the section name.
- **Buffers:** ring, user ring and perf buffers, and USDT.
- **Go packages:** `bpf/stream` for buffer events on channels, `bpf/typed` for maps and records as Go types, `bpf/cache` for the LRU and snapshot cell behind the state cache.
- **Portability:** feature probes and BTF sanitization, so one object loads on older kernels the way it does with libbpf.

## Supported kernels

Linux 5.10 or newer, on amd64 and arm64. Newer features need newer kernels: the running kernel is probed at load, and a missing feature returns its errno. The root and unprivileged suites pass on six tiers:

| amd64 | arm64 |
|---|---|
| 5.10, 6.18, 7.3.6, 7.4-rc4 | 6.17, 5.10 |

Feature-by-feature minimums, kernel configuration and the tested kernels are in [docs/kernel-support.md](docs/kernel-support.md).

## Performance

The same fixtures run through C libbpf and the Go port on one host, one pinned CPU, `GOMAXPROCS=1` and `GOGC=100`. A ratio is Go time divided by C time, so 1.00 is equal and above 1 is slower.

<details>
<summary>Benchmark table, medians of five runs on 6.18.63, Ryzen 9 5900XT, on 2026-11-29 (the BTF dedup and dump rows on 2026-11-30)</summary>

| Operation | C | Go | Go/C |
|---|---:|---:|---:|
| open `kprobe.bpf.o` | 35.2 µs | 41.8 µs | 1.19 |
| load (open, load and close) | 114.3 µs | 112.9 µs | 0.99 |
| map lookup | 611 ns | 732 ns | 1.20 |
| map update | 602 ns | 747 ns | 1.24 |
| BTF parse, vmlinux | 5.11 ms | 4.86 ms | 0.95 |
| BTF parse and access, vmlinux | 5.39 ms | 7.03 ms | 1.30 |
| BTF dedup, vmlinux | 74.1 ms | 82.8 ms | 1.12 |
| linker, two objects | 268 µs | 215 µs | 0.80 |
| kprobe attach (create the link) | 7.47 ms | 7.51 ms | 1.00 |
| kprobe detach (destroy the link) | 184.1 ms | 178.5 ms | 0.97 |
| BTF dump, `task_struct` | 1.27 ms | 2.52 ms | 1.98 |

These are end-to-end ratios, not pure language cost. The parse is lazy, as libbpf's is: the parse-alone row does not decode the types, and the parse-and-access row reads every 16th type with its name and size and looks two names up. Dedup and dump now carry the decoding the parse used to do, so their ratios include it. The map calls pay Go's system call entry and exit, which the port keeps because some map updates can block. The kprobe rows are kernel time on both sides and vary with RCU grace periods. One parsed vmlinux table keeps 8.4 MB of Go heap alive, 13.5 MB after the access, against 7.0 MB for C. Absolute times move between days on the same host, so compare a ratio only with the C run beside it. The suite is in `bench/` and `libbpf/bench_test.go`.

</details>

## Not supported

Skeleton generation, meaning the light skeleton and a `bpfgen` generator; big-endian linker input and split-BTF dedup, which have no consumer here; arena placement at a caller-chosen `map_extra` address and `perf_buffer__new_raw`'s raw record pointer, which need `unsafe`; most of libbpf's low-level `bpf.h` calls beyond the object API and `BpfMapCreate`, `BpfMapInfoByFD`, `BpfProgBindMap`, `BpfIterCreate` and `LibbpfSetMemlockRlim`; and, by design, cgo, the `unsafe` package, C consumers, BPF program authoring and non-Linux kernels. The reasons and the exact boundaries are in [docs/differences.md](docs/differences.md).

## Documentation

- [The manual](https://gobpfgo.com/): concepts, a first program, hooks, maps, CO-RE, buffers and production, with runnable examples and diagrams. The site source is in [`website/`](website/), the example programs in [`examples/`](examples/).
- [Choosing an API](https://gobpfgo.com/guides/choosing-an-api/): the five packages, from the `libbpf` port to typed maps and the state cache, and which one fits a job.
- [Kernel, feature and architecture support](docs/kernel-support.md) and [differences from libbpf](docs/differences.md).
- [Changelog](CHANGELOG.md) and [release policy](RELEASING.md).
- The package reference is in the godocs: `go doc github.com/gobpfgo/gobpfgo/libbpf`, and the same for `bpf`, `bpf/stream`, `bpf/typed` and `bpf/cache`.

## Layout and build

`libbpf/` is the core package, 1:1 with libbpf; `bpf/` is the thin object layer; `bpf/stream/` reads ring and perf buffers into channels; `bpf/typed/` reads and writes maps and buffer records as Go types and caches map state; `bpf/cache/` holds the generic LRU and snapshot cell the cache uses; `internal/` holds the UAPI layouts, the ELF and BTF readers, mmap and USDT support; `oracle/` is the C harness for the parity tests, never part of `go build`; `bench/` holds the C and Go benchmarks.

```
CGO_ENABLED=0 go build ./...
CGO_ENABLED=0 go test ./...
```

## License

LGPL-2.1-only. Derived from libbpf, dual-licensed BSD-2-Clause OR LGPL-2.1; this project elects LGPL-2.1-only. See [NOTICE](NOTICE) and [LICENSE](LICENSE).

<br>

<p align="center">
  <a href="https://github.com/gobpfgo"><img src="docs/organization.png" alt="gobpfgo organization" width="72"></a>
  <br>
  <sub><a href="https://github.com/gobpfgo">A gobpfgo organization project</a></sub>
  <br><br>
  <sub>If gobpfgo saves you a C toolchain, a star helps others find it.</sub>
</p>
