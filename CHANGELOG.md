# Changelog

All notable changes to gobpfgo are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html). While the
major version is 0, a minor release may change the public API; patch releases
are fixes only.

<!-- anchors-ok: bpf/stream bpf/typed bpf/cache | package paths, not citations -->

## [Unreleased]

### Added

- `bpf/typed`: `Cached.Wait` joins the refreshes `GetAsync` started, so the
  Object can be closed once they have finished.
- `bpf`: `OpenFS` opens an object from an `fs.FS`, so an object embedded
  with `go:embed` is loaded without a file on disk, and names it after the
  path.
- `bpf/stream`: a `RingBuffer` and a `PerfBuffer` that read one map into a
  bounded channel from a poller goroutine. `DroppedByChannel` counts the
  records the stream drops, `PerfBuffer.Lost` the records the kernel reports
  lost, and `Err` the poll error that stops the stream.
- `bpf/typed`: a packed, positional reflection codec for Go types, with a
  `bpf` struct tag for C names, IPv4 and IPv6 addresses, MAC addresses,
  fixed strings and byte arrays, times, durations, byte order and volatile
  fields, explicit `_ [N]byte` padding and a `BPFCodec` escape hatch.
  `Map[K,V]` and `PerCPUMap[K,V]` check the codec sizes against the map and
  return the map's errors unchanged; `RingBuffer[T]` and `PerfBuffer[T]`
  decode `bpf/stream` records into typed channels with `DecodeErrors`; and
  `Cached[K,V]` serves map state from an LRU with an optional TTL, stale
  snapshots on a failed refresh, and invalidation on `Update` and `Delete`.
- `bpf/cache`: a generic LRU and the `Snapshot`/`Entry` copy-on-write cell,
  with no BPF dependency.
- The manual's Choosing an API, Typed maps and buffers and State cache
  chapters, and the `step10-typed` example.
- The manual's How to write an eBPF program in Go page, the cilium/ebpf vs
  libbpfgo vs gobpfgo comparison, and a minimal ring buffer example with the
  `step11-ringbuffer` example program.

### Changed

- The manual is split into BPF fundamentals, the kernel side, and API
  guides, the Go packages, each with a landing page. A new Streams guide
  holds the `bpf` ring and perf buffer readers and `bpf/stream`, which the
  Buffers chapter covered before. The chapters moved from `/guide/` and
  `/start/what-is-ebpf/` to `/fundamentals/` and `/guides/`, and the old
  URLs redirect to the new ones.

## [0.1.0] - 2026-12-01

The first release. gobpfgo is a pure-Go port of libbpf 1.9, pinned at
[`4f05fb0`](https://github.com/libbpf/libbpf/commit/4f05fb027a08a8a66d03916cf6a68a91e2c720ea),
with no cgo and no `unsafe`.

### Added

- **Object lifecycle:** open from a file or memory, the prepare and load
  split, pinning and reuse, object BTF that is optional unless the object
  needs it, BPF tokens, the `RLIMIT_MEMLOCK` setup, and the search for a
  vmlinux image on disk.
- **Maps:** BTF map definitions, global data, `.kconfig` and `.ksyms`,
  per-CPU data, struct_ops, arena, maps of maps, placeholder descriptors,
  the element and initial-value APIs, and kernel map info.
- **Programs:** libbpf's full section table, load strategies, clones,
  callx function pointers, exception callbacks, verifier logs, and kernel
  program info.
- **Links and attach:** kprobe, kretprobe, uprobe, uretprobe, tracepoint,
  fentry, fexit, LSM, raw tracepoint, kprobe, uprobe and tracing multi,
  iter, freplace, cgroup, netns, XDP, sockmap, tcx, netkit, netfilter,
  perf event and USDT, with pin, open, update and detach.
- **BTF and CO-RE:** parse, dump, sanitize, dedup and link BTF, split
  module BTF, 32-bit BTF files, and CO-RE relocations against vmlinux,
  modules or a custom BTF.
- **Buffers:** ring buffer, user ring buffer and perf buffer.
- **The `bpf` package:** a Go object layer with explicit lifetimes over
  the core.
- **The manual:** [gobpfgo.com](https://gobpfgo.com/), from the concepts
  and a first program to hooks, maps, CO-RE, buffers and production, with
  runnable examples and diagrams.
- **Verification:** a C oracle linked against the pinned libbpf, and full
  unprivileged and root suites on six kernels from 5.10 to 7.4-rc4, on
  amd64 and arm64.

### Documentation

- The manual, the kernel and feature support page, the differences from
  libbpf, and the release policy.

### Internal

- The oracle, the six-tier test matrix, the benchmarks, `make deps`, and
  CI.

[Unreleased]: https://github.com/gobpfgo/gobpfgo/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/gobpfgo/gobpfgo/releases/tag/v0.1.0
