# gobpfgo examples

The tutorial programs of the [gobpfgo manual](https://gobpfgo.com/).
Each step is a directory under [`tutorial/`](tutorial) with a BPF program in
C, a `*.bpf.c` file that clang compiles, and a Go program, `main.go`, that
loads the compiled object with gobpfgo. The manual embeds these files, so
they are built and run before a page shows them.

| Step | What it does | Chapter |
|---|---|---|
| [`step01`](tutorial/step01) | Counts `openat(2)` calls with a tracepoint program and an array map; `core/` is the same program on the `libbpf` core. | [Your first program](https://gobpfgo.com/start/first-program/), [The two layers](https://gobpfgo.com/guides/two-layers/) |
| [`step02-tracepoint`](tutorial/step02-tracepoint) | Counts opens per file name in a hash map. | [Tracepoints](https://gobpfgo.com/fundamentals/tracepoints/) |
| [`step03-kprobe`](tutorial/step03-kprobe) | A kprobe and a kretprobe on `do_sys_openat2`. | [kprobes](https://gobpfgo.com/fundamentals/kprobes/) |
| [`step04-fentry`](tutorial/step04-fentry) | An fentry program on the same function. | [Choosing a hook](https://gobpfgo.com/fundamentals/hooks/) |
| [`step05-maps`](tutorial/step05-maps) | A config map that Go writes before the program runs. | [Maps](https://gobpfgo.com/fundamentals/maps/) |
| [`step06-helpers`](tutorial/step06-helpers) | Opens and times per process name, with helpers. | [Helpers](https://gobpfgo.com/fundamentals/helpers/) |
| [`step07-core`](tutorial/step07-core) | Opens per user ID, read through CO-RE. | [CO-RE and BTF](https://gobpfgo.com/fundamentals/core-and-btf/) |
| [`step08-buffers`](tutorial/step08-buffers) | One record per open, through a ring buffer and a perf buffer. | [Buffers](https://gobpfgo.com/fundamentals/buffers/), [Streams](https://gobpfgo.com/guides/stream/) |
| [`step09-production`](tutorial/step09-production) | A pinned map and link that outlive the process that made them. | [Production](https://gobpfgo.com/guides/production/) |
| [`step10-typed`](tutorial/step10-typed) | Per-name, per-CPU and per-open data read through typed maps, a typed ring buffer and the state cache. | [Typed maps and buffers](https://gobpfgo.com/guides/typed/) |
| [`step11-ringbuffer`](tutorial/step11-ringbuffer) | The minimal ring buffer tool: one record per open, read with [`bpf/stream`](https://github.com/gobpfgo/gobpfgo/tree/main/bpf/stream). | [A minimal ring buffer example](https://gobpfgo.com/guides/ring-buffer-example/) |

## What you need

- Linux 5.10 or newer, on amd64 or arm64, and root to run the steps.
  `step04-fentry` and `step07-core` use fentry, which needs kernel BTF, and
  on arm64 Linux 6.0. The manual's [kernel
  support](https://gobpfgo.com/reference/kernel-support/) page
  lists the minimums.
- Go 1.27 or newer.
- To build the BPF objects: `make`, clang with the BPF target, the libbpf
  headers, and `bpftool`. The Go side needs none of them.

## The Go module

This directory is its own Go module, `github.com/gobpfgo/gobpfgo/examples`.
Its [`go.mod`](go.mod) replaces `github.com/gobpfgo/gobpfgo` with the
checkout one directory up, so the examples build against the gobpfgo code
next to them, and the repository's own `go build ./...` and `go test ./...`
do not include them. Build and vet the Go side from this directory:

```sh
go build ./...
go vet ./...
```

`go build ./...` writes no binaries, since the module has several main
packages. CI runs both commands on every pull request that changes
`examples/`, and does not build the BPF objects.

## Build the BPF objects

`make` in this directory compiles every `tutorial/*/*.bpf.c` into a
`.bpf.o` next to it. The [`Makefile`](Makefile) looks for a libbpf source
checkout at `../third_party/libbpf`, which `make deps` at the repository root
fetches at the pinned commit, for `bpf_helpers.h` and libbpf's copy of the
kernel UAPI headers:

```sh
make deps
make
```

- **Another libbpf checkout:** `make LIBBPF=/path/to/libbpf`.
- **Your distribution's libbpf headers** instead of a checkout:
  `make CLANG="clang -I/usr/include/bpf"`.
- **`fatal error: 'asm/types.h' file not found`** on Debian and Ubuntu: the
  kernel headers keep `asm/` in a per-architecture directory that clang does
  not search for the BPF target. Add it:
  `make CLANG="clang -I/usr/include/$(uname -m)-linux-gnu"`.
- **`vmlinux.h`:** the CO-RE program in `step07-core` includes `vmlinux.h`,
  which `make` generates in this directory with
  `bpftool btf dump file /sys/kernel/btf/vmlinux format c`. After a reboot
  the kernel's BTF file is newer than the header, so `make` generates it
  again for the running kernel. `make VMLINUX_BTF=file` generates it from
  another kernel's BTF instead.
- **`make clean`** removes the objects and `vmlinux.h`.

The objects and `vmlinux.h` are not checked in; [`.gitignore`](.gitignore)
keeps them out.

## Run a step

Run each step as root from its own directory, since `main.go` opens the
object from the current directory. `sudo` resets `PATH`, so pass yours on to
find the `go` command:

```sh
cd tutorial/step02-tracepoint
sudo env PATH="$PATH" go run .
```

`step01`'s core version runs from `tutorial/step01` with
`sudo env PATH="$PATH" go run ./core`. Instead of root, a built binary can be
given capabilities, as the manual's [production
chapter](https://gobpfgo.com/guides/production/#privileges)
describes.

## step09 and its pins

`step09-production` has two modes, run one after the other:

```sh
cd tutorial/step09-production
sudo env PATH="$PATH" go run . pin
sudo env PATH="$PATH" go run . reuse
```

The `pin` mode pins the map `open_count` and the link `count_link` under
`/sys/fs/bpf/gobpfgo-tutorial` and exits. The pinned link keeps the program
attached after the process is gone. The `reuse` mode reads the count, then
removes both pins and the directory, which detaches and frees the program.

The `pin` mode refuses to start while `/sys/fs/bpf/gobpfgo-tutorial`
exists. If the `reuse` mode did not run, or stopped before its cleanup,
remove the pins by hand:

```sh
sudo rm -r /sys/fs/bpf/gobpfgo-tutorial
```

Removing the link's pin drops its last reference, so the kernel detaches
the program. bpffs lives in memory, so a reboot also removes the pins.
