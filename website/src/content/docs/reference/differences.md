---
title: Differences from libbpf
description: Where gobpfgo behaves differently from libbpf on purpose, the libbpf features it does not support, and what its no-cgo and no-unsafe scope rules out.
---

gobpfgo follows libbpf 1.9 development at the pinned
[`4f05fb0`](https://github.com/libbpf/libbpf/commit/4f05fb027a08a8a66d03916cf6a68a91e2c720ea)
commit, with the same names, load steps, CO-RE relocations and errnos. This
page summarizes where it differs. The source of truth is [Differences from
libbpf](https://github.com/gobpfgo/gobpfgo/blob/main/docs/differences.md) in
the repository, which gives libbpf's behavior, gobpfgo's, the status and the
impact of each difference, and is updated as differences close. Each row
below links to its entry there.

## Intentional API differences

These differences are in the Go API on purpose. Each one replaces a C
behavior that Go code could not use safely, or that does not fit Go's
ownership of resources.

| Area | What gobpfgo does | What it means for your code | Source |
|---|---|---|---|
| Detach and destroy | `BpfLinkDetach`, and `Link.Detach` in the layer, detach and release in one call: they disable the link, close its descriptors and remove the tracefs event it owns. `BpfLinkDestroy` then frees the Go value. In libbpf, `bpf_link__detach` keeps the descriptor, and `bpf_link__destroy` does the teardown. | A link cannot be reused or updated after a detach. gobpfgo's detach is libbpf's destroy. | [differences.md](https://github.com/gobpfgo/gobpfgo/blob/main/docs/differences.md#known-differences) |
| Clone options | `BpfProgramClone` takes `BpfProgLoadOpts`, which has no BPF token, program BTF or function and line records. It returns `EINVAL` after a failed prepare or load, and for an fd array shorter than its count or than the slots the program's kernel function calls name. | A clone cannot use a token or BTF records of its own. Clone the programs of an object whose prepare succeeded. | [differences.md](https://github.com/gobpfgo/gobpfgo/blob/main/docs/differences.md#known-differences) |
| Nil and zero-value handles | A nil handle returns `EINVAL` where libbpf would dereference it and crash. Freeing a zero-value ring, user ring or perf buffer leaves descriptor 0 alone. | Go code gets an error instead of a crash. | [differences.md](https://github.com/gobpfgo/gobpfgo/blob/main/docs/differences.md#known-differences) |
| struct_ops link update | `BpfLinkUpdateMap` returns `EINVAL`, before any system call, for a link that is not a struct_ops map's BPF link. libbpf reads a map descriptor from whatever link it is given. | A misuse that is undefined behavior in C gets an error. | [differences.md](https://github.com/gobpfgo/gobpfgo/blob/main/docs/differences.md#known-differences) |
| Custom section handler copies | A program keeps a copy of the section handler it matched at open, so it still loads and attaches through it after that handler is unregistered. A program that matched the fallback handler follows the fallback slot, as in libbpf. The registry is safe for concurrent use. | Unregistering a section handler does not change programs already opened. | [differences.md](https://github.com/gobpfgo/gobpfgo/blob/main/docs/differences.md#known-differences) |
| Tracing multi input checks | `BpfProgramAttachTracingMulti` takes an empty Go string as no pattern, and checks that `len(Cookies)` equals `len(IDs)`. libbpf refuses a non-NULL empty pattern and trusts the cookie count. | A wrong cookie count is refused, and an empty pattern with `IDs` attaches by ID where libbpf refuses it. | [differences.md](https://github.com/gobpfgo/gobpfgo/blob/main/docs/differences.md#known-differences) |
| The initial-value slice after the load | The load maps the kernel's `.data`, `.bss`, `.rodata` and `.kconfig` maps at a new address, so `BpfMapInitialValue`, and `Map.InitialValue`, return a new slice after the load: the live map, writable for `.data` and `.bss` and read-only for `.rodata` and `.kconfig`. libbpf maps them over the buffer it returned at open. | Fetch the slice again after the load. Writing to one taken before the load changes nothing. | [differences.md](https://github.com/gobpfgo/gobpfgo/blob/main/docs/differences.md#known-differences) |
| Map info hash | `BpfMapInfoByFD`, and `Map.Info`, take only a descriptor, so on Linux 6.18 and later they ask for a frozen array map's hash in a second request and return it in `BpfMapInfo.Hash`, nil for a map without one. In C, the caller points `bpf_map_info.hash` at its own buffer, and the request fails for a map without a hash. | A loaded `.rodata` map, which the load freezes, reports its hash; other maps report nil instead of an error. | [differences.md](https://github.com/gobpfgo/gobpfgo/blob/main/docs/differences.md#known-differences) |
| Low-level `bpf.h` calls | The core exports libbpf's object API and four `bpf.h` calls: `BpfMapCreate`, `BpfMapInfoByFD`, `BpfProgBindMap` and `BpfIterCreate`. libbpf's other `bpf.h` calls, such as `bpf_prog_load`, `bpf_btf_load`, `bpf_obj_get_info_by_fd`, `bpf_link_get_info_by_fd` and `bpf_prog_test_run_opts`, are public in C, where `LIBBPF_API` marks the API, but not in gobpfgo; `bpf_program__set_ifindex` is not provided either, because device offload is not supported. | Load programs and BTF through an object, and read kernel information with `BpfProgramInfo` and `BpfMapInfoByFD`. Reading a link's information and test-running a program have no call. | [differences.md](https://github.com/gobpfgo/gobpfgo/blob/main/docs/differences.md#known-differences) |
| Link-create option validation | The tcx, netkit and cgroup placement fields are kept apart, and nonzero fields that belong to another attach type's member return `EINVAL`. In C, `bpf_link_create_opts` is a union, read as whichever member the attach type selects. | A call that is valid C but sets fields of another member is refused. Nil or zero options behave the same in both. | [differences.md](https://github.com/gobpfgo/gobpfgo/blob/main/docs/differences.md#known-differences) |

## Unsupported features

| Feature | What libbpf does | What gobpfgo does | Source |
|---|---|---|---|
| Skeleton generation and the generated loader | Opens and loads an object through the skeleton `bpftool gen skeleton` writes, and the light skeleton through a generated loader program. | Provides neither. Open objects by path or from bytes with `bpf.OpenFile` or `bpf.OpenMem`, and find programs and maps by name. | [differences.md](https://github.com/gobpfgo/gobpfgo/blob/main/docs/differences.md#not-supported) |
| Big-endian linker input | Links big-endian objects and writes the output in their byte order. | Refuses big-endian input with `EOPNOTSUPP`. gobpfgo runs on little-endian amd64 and arm64 only. | [differences.md](https://github.com/gobpfgo/gobpfgo/blob/main/docs/differences.md#not-supported) |
| Split-BTF dedup | `btf__dedup` deduplicates BTF that has a base, such as module BTF. | `BtfDedup` refuses BTF with a base with `EOPNOTSUPP`. Nothing in gobpfgo needs it yet: the linker's BTF never has a base. | [differences.md](https://github.com/gobpfgo/gobpfgo/blob/main/docs/differences.md#not-supported) |
| Fixed-address arenas | Creates the arena with its `map_extra` and maps it at that address. | Creates the arena without it and maps it where the kernel places it, because a slice at a chosen address needs `unsafe`. Arena data, globals included, works as in libbpf, and a pinned arena is reused only when its `map_extra` is 0. | [differences.md](https://github.com/gobpfgo/gobpfgo/blob/main/docs/differences.md#not-supported) |
| BPF tokens | Derives a BPF token from a BPF filesystem that delegates BPF, `/sys/fs/bpf` by default, and loads with it. | Creates and sends no token; `BpfTokenPath` is not read. A load that only a token would allow fails with `EPERM`. | [differences.md](https://github.com/gobpfgo/gobpfgo/blob/main/docs/differences.md#not-supported) |
| Raising `RLIMIT_MEMLOCK` | Raises the limit before its first load on kernels that charge BPF memory to it, before 5.11. | Leaves the limit alone. On Linux 5.10, raise it before loading, for example with `unix.Setrlimit`. | [differences.md](https://github.com/gobpfgo/gobpfgo/blob/main/docs/differences.md#not-supported) |
| Kernel BTF from a vmlinux image on disk | Without `/sys/kernel/btf/vmlinux`, searches `/boot`, `/lib/modules/<release>` and `/usr/lib/debug` for a vmlinux image and uses its BTF. | Reads only `/sys/kernel/btf/vmlinux`; without it, CO-RE, fentry, fexit, LSM, struct_ops, iterators, tracing multi and typed `.ksyms` fail with `ESRCH`. For CO-RE, pass the image or a BTF file as `BtfCustomPath`. | [differences.md](https://github.com/gobpfgo/gobpfgo/blob/main/docs/differences.md#not-supported) |
| BTF files in 32-bit ELF | `btf__parse` reads a 32-bit ELF file's BTF with 4-byte pointers. | `BtfParse` and `BtfCustomPath` take 64-bit ELF and raw BTF only, and return `LIBBPF_ERRNO__FORMAT` (4001) for 32-bit ELF. | [differences.md](https://github.com/gobpfgo/gobpfgo/blob/main/docs/differences.md#not-supported) |
| `perf_buffer__new_raw` | Hands its callback a raw `perf_event_header` pointer. | Not provided, because raw pointers stay out of the API. The sample and lost callbacks of `PerfBufferNew`, and of `bpf.NewPerfBuffer`, cover the buffer. | [differences.md](https://github.com/gobpfgo/gobpfgo/blob/main/docs/differences.md#not-supported) |

## Scope: no cgo and no unsafe

gobpfgo is a Go library for Go callers. It has no C ABI and no C callers,
uses neither cgo nor the `unsafe` package, and runs on Linux only. BPF
programs stay in C, compiled by clang: gobpfgo is the loader, not a compiler,
and ships no BPF-side headers. The [scope
row](https://github.com/gobpfgo/gobpfgo/blob/main/docs/differences.md#not-supported)
of the canonical page and the README's [Not
supported](https://github.com/gobpfgo/gobpfgo/blob/main/README.md#not-supported)
section state this scope.

Several rows above follow from it. Without `unsafe`, memory the kernel
shares reaches Go only as byte slices from `mmap(2)` at an address the kernel
chooses, which rules out fixed-address arenas and keeps the initial-value
slice from staying at one address across the load; and raw pointers, such as
the one `perf_buffer__new_raw` hands its callback, stay out of the API.
Without C unions, link-create options are separate Go fields, which is why
fields of the wrong attach type are refused.

## Where to go next

- [API reference](/reference/api/): the calls of both packages, by
  task.
- [Kernel support](/reference/kernel-support/): the oldest kernel
  for each feature, and the kernel configuration.
- [The two layers](/guide/two-layers/): when to use the `bpf` layer
  and when the `libbpf` core.
