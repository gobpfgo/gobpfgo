# gobpfgo

<!-- anchors-ok: BSD-2 LGPL-2.1-only LGPL-2 | SPDX and license identifiers, not citations -->

Repository: [gobpfgo/gobpfgo](https://github.com/gobpfgo/gobpfgo).

gobpfgo is a pure-Go port of libbpf with no cgo and no unsafe, licensed LGPL-2.1-only. It follows libbpf 1.9 development at the pinned [`4f05fb0`](https://github.com/libbpf/libbpf/commit/4f05fb027a08a8a66d03916cf6a68a91e2c720ea) commit, keeps the core API close to 1:1, and targets Linux 5.10 or newer on amd64 and arm64. It is tested against real libbpf through a C oracle, with root and unprivileged suites on 5.10, 6.18, 7.3.6, 7.4-rc4, arm64 6.17 and arm64 5.10.

## What works

- Object open, load and close; ELF and BTF parsing; BTF type and typed-data dumps; BTF dedup; the static linker with exact BTF output.
- CO-RE access specs, field, flexible array, type, type-match and enum relocations, candidate search and narrowing, field-offset ambiguity, no-target local validation and the failed-relocation verifier log.
- Map create, lookup, update, delete, lookup-and-delete, next-key, pinning, reuse, placeholders and initial values; global `.data`, `.rodata`, `.bss`, `.kconfig`, `.ksyms`, `.extern`, per-CPU and arena data maps; struct_ops maps, including registering a BPF TCP congestion control.
- Ring, user ring and perf buffers; the print callback; USDT; kprobe and uprobe in Default, Legacy, Perf and Link modes; `ksyscall`; tracepoint; fentry, fexit, fmod_ret, tp_btf, LSM and raw tracepoint; kprobe multi and session; uprobe multi and session; cgroup, network namespace, XDP, sockmap, tcx, netkit and netfilter links; iter and freplace; tracing multi; kernel module attach targets; link pin, open, update and destroy; automatic attach.
- Function patterns for kprobe multi and session and for uprobe multi, the feature and probe matrix, BTF sanitization for every conversion, the `?` and `!` load strategies, and the `bpf` object layer with explicit lifetimes and `ErrClosed`.

## Not supported

- Skeleton generation: the light skeleton and a `bpfgen` generator are not provided. Load objects through the `libbpf` and `bpf` packages.
- Big-endian linker input and split-BTF dedup. Neither has a consumer in this port; both are rejected explicitly.
- Arena placement at a caller-chosen `map_extra` address, which needs `unsafe`; arena globals use the kernel-chosen mapping.
- C ABI or C consumers, cgo, the `unsafe` package, BPF program authoring (programs stay in C and are compiled by clang), and Windows or non-Linux kernels.

## Performance

The benchmark suite is in `bench/` and `libbpf/bench_test.go`; it runs the same fixtures through C libbpf and the Go port on one host, one pinned CPU, `GOMAXPROCS=1` and `GOGC=100`. Medians of five runs on 6.18.63, Ryzen 9 5900XT, on 2026-11-29:

| Operation | C | Go | Go/C |
|---|---:|---:|---:|
| open `kprobe.bpf.o` | 35.2 µs | 41.8 µs | 1.19 |
| load (open, load and close) | 114.3 µs | 112.9 µs | 0.99 |
| map lookup | 611 ns | 732 ns | 1.20 |
| map update | 602 ns | 747 ns | 1.24 |
| BTF parse, vmlinux | 5.11 ms | 4.86 ms | 0.95 |
| BTF parse and access, vmlinux | 5.39 ms | 7.03 ms | 1.30 |
| BTF dedup, vmlinux | 75.0 ms | 114.0 ms | 1.52 |
| linker, two objects | 268 µs | 215 µs | 0.80 |
| kprobe attach (create the link) | 7.47 ms | 7.51 ms | 1.00 |
| kprobe detach (destroy the link) | 184.1 ms | 178.5 ms | 0.97 |
| BTF dump, `task_struct` | 1.27 ms | 2.85 ms | 2.24 |

A ratio is Go time divided by C time, so 1.00 is equal and above 1 is slower. These are end-to-end ratios, not pure language cost. The parse is lazy, as libbpf's is: the row for parse alone does not decode the types, and the parse-and-access row reads every 16th type with its name and size and looks two names up. Dedup and dump now carry the decoding the parse used to do, so their ratios include it. The map calls pay Go's system call entry and exit, which the port keeps because some map updates can block. The kprobe rows are kernel time on both sides and vary with RCU grace periods. One parsed vmlinux table keeps 8.4 MB of Go heap alive, 13.5 MB after the access, against 7.0 MB for C. Absolute times move between days on the same host, so compare a ratio only with the C run beside it.

## Layout

```
libbpf/          core package, 1:1 with libbpf
bpf/             thin object layer
internal/sys/    UAPI layouts, bpf(), perf_event_open
internal/elf/    ELF reader
internal/btf/    BTF parser and linker support
internal/mmap/   mmap and ring memory
oracle/          C harness for parity tests, never part of go build
bench/           C and Go benchmarks
```

## Build

```
CGO_ENABLED=0 go build ./...
CGO_ENABLED=0 go test ./...
```

## License

LGPL-2.1-only. Derived from libbpf, dual-licensed BSD-2-Clause OR LGPL-2.1; this project elects LGPL-2.1-only. See [NOTICE](NOTICE) and [LICENSE](LICENSE).
