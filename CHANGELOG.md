# Changelog

All notable changes to gobpfgo are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html). While the
major version is 0, a minor release may change the public API; patch releases
are fixes only.

<!-- anchors-ok: bpf/stream | a package path, not a citation -->

## [Unreleased]

### Added

- `bpf/stream`: a `RingBuffer` and a `PerfBuffer` that read one map into a
  bounded channel from a poller goroutine. `DroppedByChannel` counts the
  records the stream drops, `PerfBuffer.Lost` the records the kernel reports
  lost, and `Err` the poll error that stops the stream.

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
