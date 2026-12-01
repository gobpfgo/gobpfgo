# Kernel, feature and architecture support

<!-- anchors-ok: CONFIG_BPF_SYSCALL CONFIG_DEBUG_INFO_BTF CONFIG_DEBUG_INFO_BTF_MODULES CONFIG_BPF_LSM CONFIG_KALLSYMS_ALL CONFIG_FPROBE CONFIG_BPF_JIT | kernel config symbols, not citations -->

This page lists, feature by feature, the oldest kernel where gobpfgo can use
it on amd64 and on arm64, and the kernels the test suites run on.

- **5.10 is the floor.** The library targets Linux 5.10 or newer. Nothing
  below that is tested or supported.
- **These are minimums, not maximums.** A row gives the oldest kernel where
  the feature works; newer kernels keep it.
- **The running kernel is probed at load.** The library checks what the kernel
  can do as libbpf does, and converts or drops what it cannot take: newer BTF
  kinds are sanitized for older kernels, and a `.percpu` data map is skipped
  where per-CPU global data is missing. A feature the kernel lacks fails the
  call that needs it with the kernel's errno, such as `EINVAL`, `EOPNOTSUPP`
  or `ENOTSUPP` (524).
- **Versions are upstream releases.** Distribution kernels often backport BPF
  features, so a probe that succeeds on an older version number is fine.

"any" means the feature runs in user space and makes no `bpf()` call.

## Objects, programs and BTF

| Feature | amd64 | arm64 | Notes |
|---|---|---|---|
| Object open and load | 5.10 | 5.10 | The open alone needs no kernel. |
| BTF-defined maps | 5.10 | 5.10 | |
| CO-RE relocations | 5.10 | 5.10 | Needs kernel BTF, or a BTF file given as `BtfCustomPath`. |
| `.kconfig` and `.ksyms` externs | 5.10 | 5.10 | Config from `/boot/config-<release>` or `/proc/config.gz`; data symbols need `CONFIG_KALLSYMS_ALL`. |
| Static linker, BTF dedup, BTF type and typed-data dumps | any | any | |
| Function pointers in read-only data (callx) | 7.4 | 7.4 | Needs the BPF JIT. |
| Exceptions (`bpf_throw`) | 6.7 | 6.7 | The arm64 6.17 tier skips one test because that kernel hangs in `bpf_throw` under fentry; the feature is present, but no arm64 tier exercises it. |
| BPF token | 6.9 | 6.9 | For a process in a user namespace, from a BPF filesystem mount that delegates commands, maps, programs and attach types. The default attempt at `/sys/fs/bpf` is made on every kernel and goes on without a token where the kernel refuses it, as 5.10 does with `EINVAL`; a path set in `BpfTokenPath` or `LIBBPF_BPF_TOKEN_PATH` fails the load instead. Tested on 6.18 and, for the refusal, 5.10; no arm64 tier runs it. |

## Maps and buffers

| Feature | amd64 | arm64 | Notes |
|---|---|---|---|
| Global data: `.data`, `.rodata`, `.bss` | 5.10 | 5.10 | The object load binds the object's `.rodata` maps to each program it loads with `BPF_PROG_BIND_MAP`, which came in 5.10, so it is not probed. |
| Per-CPU global data (`.percpu`) | 7.3 | 7.3 | Probed. Older kernels skip the data map: an object that declares it still loads, and a program that reaches it fails the load. |
| Arena globals | 6.9 | 6.9 | The arm64 JIT support landed separately; no arm64 tier between 5.10 and 6.17 exercises it. |
| struct_ops maps | 5.10 | 6.0 | The callbacks need trampolines. On 5.10 the tests register a TCP congestion control without sending traffic through it. |
| struct_ops links | 6.4 | 6.4 | `BpfLinkUpdateMap` swaps a link's map from 6.4 too. |
| struct_ops links on cgroups | 7.4 | 7.4 | `BpfMapAttachCgroupOpts` needs a struct_ops type the kernel attaches to cgroups, such as `bpf_tcp_ops`. Tested on 7.4-rc4; 6.18 and 7.3.6 lack it and ignore the cgroup, registering the map for the whole system, as they do for libbpf. No arm64 tier runs 7.4 yet. |
| Map hash in `BpfMapInfo.Hash` | 6.18 | 6.18 | Frozen array maps only, such as a loaded `.rodata`. Tested on 6.18; no arm64 tier runs 6.18. |
| Perf buffer | 5.10 | 5.10 | |
| Ring buffer | 5.10 | 5.10 | In the kernel since 5.8. |
| User ring buffer | 6.1 | 6.1 | The test fixture also needs 6.4 for the `bpf_dynptr_size` kfunc. |

## Tracing

| Feature | amd64 | arm64 | Notes |
|---|---|---|---|
| BPF cookie | 5.15 | 5.15 | Carried by perf links, which the kprobe and uprobe Link attach mode also needs. |
| kprobe, kretprobe, tracepoint, uprobe, uretprobe | 5.10 | 5.10 | Default, Legacy and Perf attach modes; Link mode from 5.15. |
| kprobe multi | 5.18 | 6.14 | arm64 has fprobe, which these links use, from 6.14. |
| kprobe session | 6.10 | 6.14 | Same fprobe requirement on arm64. |
| uprobe multi | 6.6 | 6.6 | |
| uprobe session | 6.13 | 6.13 | |
| USDT | 5.10 | 5.10 | One uprobe per call site on 5.10, with BPF cookies from 5.15, and one uprobe multi link from 6.6. Semaphores are reference counted from 5.10. The arm64 attach tests skip because the target binary is x86-64; the arm64 argument parser is tested against libbpf. |
| fentry, fexit, fmod_ret | 5.10 | 6.0 | arm64 has no BPF trampoline or text poke before 6.0. |
| freplace | 5.10 | 6.0 | Same trampoline requirement. |
| LSM | 5.10 | 6.0 | Needs `bpf` in the boot `lsm=` list. LSM programs attach through a trampoline. The 5.10 tier does not exercise a hook because its boot has no `bpf` in `lsm=`. |
| iter | 5.10 | 5.10 | |
| Tracing multi: `fentry.multi`, `fexit.multi`, `fsession.multi` | 7.2 | 7.2 | No arm64 tier runs 7.2 or newer yet. |
| Kernel module attach targets | 5.11 | 5.11 | Needs module BTF. The fentry, fexit and fmod_ret forms also need 6.0 on arm64. |

## Network and cgroup

| Feature | amd64 | arm64 | Notes |
|---|---|---|---|
| XDP link | 5.10 | 5.10 | In the kernel since 5.9. |
| XDP link update | 5.10 | 5.10 | |
| tcx | 6.6 | 6.6 | |
| netkit | 6.7 | 6.7 | |
| netfilter | 6.4 | 6.4 | |
| sockmap links | 6.10 | 6.10 | |
| cgroup program revisions | 6.17 | 6.17 | `BPF_F_BEFORE`, `BPF_F_AFTER` and the expected revision; plain cgroup links work on 5.10. |

## Tested kernels

The root and unprivileged suites run on six kernels. On 2026-12-01 both passed
on all six at [`d6cd71f`](https://github.com/gobpfgo/gobpfgo/commit/d6cd71f1998522f763fbaf6d044a025893bdd83f).

| Arch | Kernel | Distribution | Notes |
|---|---|---|---|
| amd64 | 5.10.262 (`5.10.0-46-cloud-amd64`) | Debian 11 | The floor |
| amd64 | 6.18.63 | Arch Linux, LTS kernel | Generates the oracle fixtures; runs the benchmarks |
| amd64 | 7.3.6 | Arch Linux | First tier with per-CPU global data and tracing multi |
| amd64 | 7.4-rc4 | Fedora Rawhide | First tier with callx |
| arm64 | 6.17 (`6.17.0-41-generic`) | Ubuntu 25.10 | Generates the arm64 layout fixtures |
| arm64 | 5.10 (`5.10.0-46-cloud-arm64`) | Debian 11.11 | The arm64 floor, without BPF trampolines |

A feature the kernel lacks skips its tests on that tier, and the skip names
the missing feature. CI builds, vets and runs the unprivileged suite on every
pull request.

## Kernel configuration

- **BPF syscall:** `CONFIG_BPF_SYSCALL=y`, and `CONFIG_BPF_JIT=y` for callx and
  arenas.
- **BTF:** `CONFIG_DEBUG_INFO_BTF=y`, read from `/sys/kernel/btf/vmlinux` or,
  when that is missing, as libbpf does, from the first vmlinux image of the
  running kernel on disk whose BTF parses: `/boot/vmlinux-<release>`,
  `/lib/modules/<release>/vmlinux-<release>`,
  `/lib/modules/<release>/build/vmlinux`,
  `/usr/lib/modules/<release>/kernel/vmlinux` and three `/usr/lib/debug`
  paths. CO-RE, typed `.ksyms`, fentry, fexit, LSM, struct_ops, iter and
  tracing multi targets need it, and fail with `ESRCH` when neither has it.
  `BtfCustomPath` can supply the BTF for CO-RE instead.
- **Module BTF:** `CONFIG_DEBUG_INFO_BTF_MODULES=y` for `module:function`
  targets, module struct_ops types and module ksyms.
- **tracefs:** mounted at `/sys/kernel/tracing` or
  `/sys/kernel/debug/tracing`, for tracepoints, the Legacy kprobe and uprobe
  modes and the function lists that kprobe multi patterns read.
- **fprobe:** `CONFIG_FPROBE=y` for kprobe multi and kprobe session.
- **bpffs:** mounted at `/sys/fs/bpf` to pin maps, programs and links.
- **LSM:** `CONFIG_BPF_LSM=y` and `bpf` in the boot `lsm=` list; check
  `/sys/kernel/security/lsm`.
- **Symbols:** a readable `/proc/kallsyms` for `.ksyms` and module targets;
  `CONFIG_KALLSYMS_ALL=y` for data symbols.
- **Permissions:** loading and attaching need root, or `CAP_BPF` plus
  `CAP_PERFMON` for tracing programs and `CAP_NET_ADMIN` for network ones.
  Opening objects, linking, dedup and dumps need no privileges.
- **Locked memory:** kernels before 5.11 charge BPF maps and programs to
  `RLIMIT_MEMLOCK`. As libbpf does, gobpfgo raises the process's limit to
  infinity before its first map, program or BTF load there, or to the value
  of `LibbpfSetMemlockRlim`, which 0 turns off. A process without
  `CAP_SYS_RESOURCE` cannot raise it past its hard limit, and a load past
  the limit then fails with `EPERM`.

## Not supported

- Skeleton generation: the light skeleton and a `bpfgen` generator are not
  provided. Load objects through the `libbpf` and `bpf` packages.
- Big-endian linker input and split-BTF dedup. Neither has a consumer in this
  port; both are rejected explicitly.
- Arena placement at a caller-chosen `map_extra` address, which needs
  `unsafe`; arena globals use the kernel-chosen mapping.
- Not ported yet: BTF files in 32-bit ELF.

Other differences from libbpf, intentional or gaps being closed, are listed in
[Differences from libbpf](differences.md).
