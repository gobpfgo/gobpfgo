# Changelog

All notable changes to gobpfgo are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html). While the
major version is 0, a minor release may change the public API; patch releases
are fixes only.

<!-- anchors-ok: bpf/stream bpf/typed bpf/cache | package paths, not citations -->

## [0.3.0] - 2027-01-01

### Changed

- The port follows libbpf
  [`1b5fe83`](https://github.com/libbpf/libbpf/commit/1b5fe836003adb2e5dc649ba600f70523c551d42),
  36 upstream commits after the `cd87fc1` pin that 0.2.1 carried.
  `make deps` fetches that commit, so an existing `third_party/libbpf`
  has to be removed or checked out again first. The other upstream
  commits add builder API the port does not carry
  (`btf__add_loc_param_opts`), kernel-side uapi documentation, light
  skeleton and gen_loader work outside its scope, and CI changes; none
  alters behavior the port has.
- The oracle fixtures record the new pin. Every fixture this box can
  produce was regenerated against a libbpf built at it and came out
  unchanged apart from the values that differ from one run to the next:
  the arena pointer addresses, the kernel ids in `load.json`, the cookie
  counts in `attach.json` and the sample count in `perfbuf.json`.
  `layout-arm64.json` needs an arm64 host and
  `struct-ops-attach-cgroup.json` a kernel whose BTF has `bpf_tcp_ops`;
  neither can be produced here, so only their commit field moved.
  section_defs is the same at `1b5fe83`, so the section table test names
  that commit too.
- `libbpf`: a `.ksyms` function extern resolves through a family scan of
  every FUNC sharing its essential name prefix, and the candidate whose
  prototype matches wins; a second compatible candidate is ENOTUNIQ even
  for a weak extern, because ambiguity is not absence, and modules are
  searched only when vmlinux holds no candidate at all.
- `libbpf`: BPF_PROG_LOAD sends the attribute's grown tail: upstream added
  entries, entry_cnt and entry_rec_size past keyring_id so user space can
  load several main programs over one copy of their functions, and libbpf
  passes offsetofend(entry_rec_size), 184 bytes, whether it fills them or
  not. The port mirrors the size and the layout; it never sets the fields,
  so they travel as zero.

### Fixed

- `btf`: the BTF parser refuses a blob whose FUNC_PROTO returns a type
  past the table with EINVAL and libbpf's message, checking the return
  type before its parameters like upstream does.
- `libbpf`: an ALU or ALU64 CO-RE relocation patch whose value does not
  fit the instruction's imm is poisoned with a warning naming the value
  instead of being written: a 32-bit ALU zero-extends its imm and a
  64-bit ALU64 sign-extends it, so a value outside that range cannot be
  patched in.
- `btf`: CO-RE relocation matching compares integer types before names,
  requiring equal sizes and then signedness unless either type is plain
  char, so one integer under two BTF names matches; clang and gcc can
  name the same type "unsigned short" against "short unsigned int".
- `libbpf`: map-in-map slots are written in a second round after every
  slot target exists, because GCC and the static linker emit an outer
  map before its inner ones; and a slot whose target was not created
  fails with EINVAL and libbpf's message instead of the kernel refusing
  the placeholder descriptor.

### Added

- `libbpf`: the object's token goes with the iteration and the opening
  of each module when it reads module BTFs, so a user namespace can read
  them through a delegated token, and the token is prepared before an
  attach target's BTF lookup runs.

## [0.2.1] - 2026-12-18

### Changed

- The README is a landing page now: it leads with the payoff and a
  two-command example, gives the comparison with cilium/ebpf its own
  section, folds the benchmark table behind a summary, and points at
  `docs/differences.md` for the unsupported list. No claim or number
  changed.

### Fixed

- The `struct-ops-attach-cgroup` oracle fixture records the pinned libbpf
  commit, so every fixture is at the pin again.
- `staticcheck` is clean: dead assignments, dead code and three struct
  literals that are conversions, with the two findings that mirror libbpf
  or a test pattern marked instead of changed.

### Added

- CI checks the pin in every Go header and oracle fixture, and runs
  `staticcheck`.

## [0.2.0] - 2026-12-15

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
- `libbpf`: a pointer stored in a global `__arena` variable is relocated at
  load to the address of the variable it points at, and the static linker
  keeps such a pointer to a static `__arena` variable. Zero-initialized
  `__arena` variables in `.bss.addr_space.1` follow the arena's data
  instead of becoming a `.bss` map, and either section without an `ARENA`
  map fails the open with `ENOENT`.

### Changed

- The manual is split into BPF fundamentals, the kernel side, and API
  guides, the Go packages, each with a landing page. A new Streams guide
  holds the `bpf` ring and perf buffer readers and `bpf/stream`, which the
  Buffers chapter covered before. The chapters moved from `/guide/` and
  `/start/what-is-ebpf/` to `/fundamentals/` and `/guides/`, and the old
  URLs redirect to the new ones.
- The port follows libbpf
  [`cd87fc1`](https://github.com/libbpf/libbpf/commit/cd87fc1534600d92aaaad4b8bc086d0b3b2da4f5),
  34 upstream commits after the 0.1.0 pin. `make deps` fetches that
  commit, so an existing `third_party/libbpf` has to be removed first.
- `libbpf`: an `ARENA` map without `max_entries` gets 4 GiB of pages
  instead of 0, which the kernel rejects.
- `libbpf`: `RingBufferPoll`, `RingBufferConsume` and `RingBufferConsumeN`
  return `EOPNOTSUPP` when the reader holds a ring of a
  `BPF_F_RB_OVERWRITE` map, whose producer can overwrite unread records.
- `libbpf`: `BpfProgramSetLoadStrategy` and `BpfProgramSetAutoload` refuse
  a subprogram with `EINVAL` for every strategy, not only the manual one.
- `libbpf`: the BTF dump prints a type tag named `arena` like any other
  type tag, prints the decl tags that target a type tag in its place, and
  prints a kflagged decl or type tag as is, without
  `__attribute__((...))`.

### Fixed

- `libbpf`: 32-bit enum values are zero-extended unless the enum is
  signed, in the typed dump, in a map definition's `__ulong` fields and in
  CO-RE enum value relocations.
- `libbpf`: the typed dump reads an unaligned enum's value instead of 0,
  and checks an enum bitfield for zero by its bits alone.
- `libbpf`: a CO-RE relocation of an ALU instruction whose local value has
  bit 31 set no longer fails as an unexpected instruction.
- `libbpf`: a struct_ops program for member 59, 60 or 61 of a struct in a
  module loads, and no map of a `?.struct_ops` or `?.struct_ops.link`
  section is created by default, not only the first one.
- `libbpf`: the static linker refuses an `__arena` extern and its
  definition in different sections with `EINVAL` instead of panicking.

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

[Unreleased]: https://github.com/gobpfgo/gobpfgo/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/gobpfgo/gobpfgo/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/gobpfgo/gobpfgo/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/gobpfgo/gobpfgo/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/gobpfgo/gobpfgo/releases/tag/v0.1.0
