# Differences from libbpf

gobpfgo follows libbpf 1.9 development at the pinned
[`4f05fb0`](https://github.com/libbpf/libbpf/commit/4f05fb027a08a8a66d03916cf6a68a91e2c720ea)
commit. This page lists where it differs from that libbpf, and whether each
difference is intentional or a gap that is being closed. It is updated as the
gaps close.

## Not supported

| Feature | What libbpf does | What gobpfgo does | Why |
|---|---|---|---|
| Skeleton generation and the generated loader | Opens and loads an object through the skeleton that `bpftool gen skeleton` writes, and the light skeleton through a generated loader program. | Provides neither the light skeleton nor a `bpfgen` generator. | Left out for now. Load objects through the `libbpf` and `bpf` packages. |
| Big-endian linker input | Links big-endian objects and writes the output in their byte order. | Rejects big-endian input with `EOPNOTSUPP`. | No consumer: the port runs on little-endian amd64 and arm64 only. |
| Split-BTF dedup | `btf__dedup` dedups BTF that has a base, such as module BTF. | Dedup runs only inside the linker, and refuses BTF with a base with `EOPNOTSUPP`. | The linker's BTF never has a base, so nothing in the port needs it yet. |
| Fixed-address arenas | Reads the arena's `map_extra` and maps the arena at that address with `MAP_FIXED`. | Reads no `map_extra` and maps the arena where the kernel places it. Arena data, globals included, works as in libbpf. | A byte slice at a chosen address needs `unsafe`, and a fixed address is a niche need. |
| `perf_buffer__new_raw` | Hands its callback a raw `perf_event_header` pointer. | Not provided. | The no-`unsafe` rule keeps raw pointers out of the API. The sample and lost callbacks of `PerfBufferNew` cover the buffer. |
| C ABI, cgo, `unsafe`, BPF program authoring, non-Linux kernels | Is a C library for C callers. | Is a Go library for Go callers; BPF programs stay in C, compiled by clang. | Out of scope. See [Not supported](../README.md#not-supported) in the README. |

## Known differences

| Area | libbpf | gobpfgo | Status | Impact |
|---|---|---|---|---|
| Custom section handlers | `libbpf_register_prog_handler` registers project-specific section names. | Not provided. | Gap, being added | A program in a project-specific `SEC()` name opens without a type and has no automatic attach; set the type with `BpfProgramSetType` and attach it explicitly. |
| Link-create option validation | `bpf_link_create_opts` is a C union, so tcx, netkit and cgroup placement fields are read as whichever member the program's attach type selects. | Keeps each member's fields apart and returns `EINVAL` for nonzero fields that belong to another member. | Intentional (no C union) | A call that is valid C but sets fields of another member is rejected. Nil or zero options behave the same in both. |
| Attaching an unloaded program whose section has no automatic attach, such as xdp, tc, socket or the cgroup forms | `bpf_program__attach` returns `EOPNOTSUPP`. | `BpfProgramAttach` returns `EINVAL`, because it checks the descriptor before it learns that the section has no attach. | Gap, being fixed | The error code differs for that misuse. |
| Link detach | `bpf_link__detach` detaches the link and keeps its descriptor. | `BpfLinkDetach` disables the link, closes its descriptors and removes the tracefs event it owns. | Intentional, under review | A link cannot be reused after `BpfLinkDetach`. |
| Perf event attribute size | Passes 176 bytes, the size of `perf_event_attr` in libbpf's UAPI headers, when it opens a kprobe, uprobe, tracepoint or perf buffer event. | Passes 128 bytes. | Gap, being fixed | None today, because the kernel accepts both. Attribute fields past 128 bytes would be missed. |
| Poll and reserve timeouts | The timeout is a C `int`, so a caller's wider value is cut to its low 32 bits. | `RingBufferPoll` and `PerfBufferPoll` take a Go `int` and pass its low 32 bits, the same value. `UserRingBufferReserveBlocking` refuses a timeout past 32 bits with `EINVAL`. | Gap, being aligned | A timeout past 32 bits behaves differently between the buffer APIs. |
| Nil and zero-value handles | Dereferences the pointer and crashes. | Returns `EINVAL`. Freeing a zero-value ring, user ring or perf buffer leaves descriptor 0 alone. | Intentional (Go safety) | Go code gets an error instead of a crash. |
| Tracing multi input checks | A non-NULL empty pattern is `EINVAL`, and the cookie count is trusted. | `BpfProgramAttachTracingMulti` takes an empty Go string as no pattern and checks that `len(Cookies)` equals `len(IDs)`. | Intentional Go API mapping | A wrong cookie count is refused instead of read past, and an empty pattern with `IDs` attaches by ID where libbpf refuses it. Both rules are in the godoc. |
| USDT section auto-attach | `bpf_program__attach` attaches a `usdt/<path>:<provider>:<name>` section. | `BpfProgramAttach` returns `EOPNOTSUPP` for it; `BpfProgramAttachUsdt` attaches the same probe. | Gap, being fixed | Declarative USDT sections need the explicit call. |
| Map-in-map inner maps | Parses the inner map template of an array-of-maps or hash-of-maps definition, creates it and sets `inner_map_fd`. | Does not parse the inner map. | Gap, being added | Array-of-maps and hash-of-maps definitions in `.maps` are incomplete. `BpfMapCreate` takes an `InnerMapFD` for a map created by hand. |
| Live data maps | Creates `.data`, `.bss` and `.rodata` with `BPF_F_MMAPABLE` and maps the kernel map over its copy, so `bpf_map__initial_value` is live memory after the load. | `BpfMapInitialValue` returns a copy after the load. The arena map is the exception: its slice is the live arena. | Gap, being added | Writes through the returned slice after the load do not reach the program; use `BpfMapUpdateElem`. |
| Prepare and load split, and smaller calls | Has `bpf_object__prepare`, `bpf_program__set_insns`, `bpf_program__clone`, `bpf_program__set_log_level`, `bpf_program__set_log_buf`, the program and map autoattach accessors, `bpf_map__set_max_entries`, `bpf_map__map_extra` and its setter, `bpf_map__set_inner_map_fd`, `bpf_map__attach_cgroup_opts` and `bpf_link__update_map`. | Does not have them yet. | Gap, being added | A C loader that relies on one of these calls needs a workaround, such as the lower-level map and program calls of the `libbpf` package. |
| BTF parser edges | Sizes a type of an unknown kind from the BTF layout section, checks the string section, knows the `LOC_PARAM`, `LOC_PROTO` and `LOCSEC` kinds, reads a `.BTF.base` distilled base, and orders module BTFs by ID. | Refuses unknown kinds, skips the string section checks, lacks those three kinds, ignores `.BTF.base` and orders module BTFs by name. | Gap, being added | BTF with newer kinds, and module BTF with a distilled base, can fail to parse. |
| Kernel refusal of the object BTF | Continues without BTF, unless the object has struct_ops. | Fails the load. | Gap, being fixed | An old kernel that refuses the object's BTF fails the load where libbpf carries on. |
