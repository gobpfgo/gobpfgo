// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/btf.c
// libbpf-source: src/libbpf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: btf__new, btf__parse, btf__type_cnt, btf__free, bpf_object__btf

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	"github.com/gobpfgo/gobpfgo/internal/elf"
	"golang.org/x/sys/unix"
)

// Btf is a parsed BTF type table. The dump and future BTF APIs take it as the
// type source. A Btf returned by BpfObjectBTF is owned by the object and must
// not be freed by the caller.
type Btf struct {
	spec *btf.Spec
}

// BtfNew parses a raw BTF blob, such as the contents of .BTF or
// /sys/kernel/btf/vmlinux.
func BtfNew(data []byte) (*Btf, error) {
	if len(data) == 0 {
		return nil, &Error{Op: "btf__new", Errno: unix.EINVAL}
	}
	spec, err := btf.Parse(data, binary.NativeEndian)
	if err != nil {
		return nil, &Error{Op: "btf__new", Errno: errnoFromError(err), Log: err.Error()}
	}
	return &Btf{spec: spec}, nil
}

// BtfParse parses a BTF file: a raw BTF blob, such as
// /sys/kernel/btf/vmlinux, in either byte order, or an ELF object with a
// .BTF section, whose DATASEC sizes are filled in from the ELF sections.
//
// A file that cannot be opened returns the open errno, such as ENOENT, and
// one that cannot be read, or is shorter than the 2-byte BTF magic, returns
// EIO. A file without the BTF magic is read as ELF: one that is not an ELF
// object returns libbpf's LIBBPF_ERRNO__FORMAT (4001), and an ELF object
// without a .BTF section ENODATA. BTF that does not parse returns EINVAL.
func BtfParse(path string) (*Btf, error) {
	spec, err := parseBTFFile(path)
	if err != nil {
		return nil, err
	}
	return &Btf{spec: spec}, nil
}

// parseBTFFile reads and parses the BTF file at path with the errors
// BtfParse describes.
func parseBTFFile(path string) (*btf.Spec, error) {
	const op = "btf__parse"

	data, err := readBTFFile(path)
	if err != nil {
		return nil, &Error{Op: op, Errno: errnoFromError(err), Path: path, Log: err.Error()}
	}
	if len(data) < 2 {
		return nil, &Error{Op: op, Errno: unix.EIO, Path: path, Log: "file is shorter than the BTF magic"}
	}
	if order, ok := btfByteOrder(data); ok {
		spec, err := btf.Parse(data, order)
		if err != nil {
			return nil, &Error{Op: op, Errno: errnoFromError(err), Path: path, Log: err.Error()}
		}
		return spec, nil
	}

	obj, err := elf.OpenBytes(data)
	if err != nil {
		return nil, &Error{Op: op, Errno: libbpfErrnoFormat, Path: path, Log: err.Error()}
	}
	if len(obj.BTF) == 0 {
		return nil, &Error{Op: op, Errno: unix.ENODATA, Path: path, Log: "no .BTF section"}
	}
	spec, err := btf.Parse(obj.BTF, obj.ByteOrder)
	if err != nil {
		return nil, &Error{Op: op, Errno: errnoFromError(err), Path: path, Log: err.Error()}
	}
	if err := spec.FixupDatasecSizes(sectionSizes(obj)); err != nil {
		return nil, &Error{Op: op, Errno: unix.EINVAL, Path: path, Log: err.Error()}
	}
	return spec, nil
}

// readBTFFile returns the contents of path, read into a buffer of the size
// the file reports, as sysfs does for the kernel BTF. An open failure keeps
// its errno; a read failure, such as reading a directory, is EIO, as libbpf
// reports a short read.
func readBTFFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var buf bytes.Buffer
	if info, err := f.Stat(); err == nil && info.Size() > 0 {
		buf.Grow(int(info.Size()) + bytes.MinRead)
	}
	if _, err := buf.ReadFrom(f); err != nil {
		return nil, fmt.Errorf("read %s: %v: %w", path, err, unix.EIO)
	}
	return buf.Bytes(), nil
}

// btfByteOrder reports whether data starts with the BTF magic in either
// byte order, and returns the byte order the blob is in.
func btfByteOrder(data []byte) (binary.ByteOrder, bool) {
	switch {
	case binary.LittleEndian.Uint16(data) == btfMagic:
		return binary.LittleEndian, true
	case binary.BigEndian.Uint16(data) == btfMagic:
		return binary.BigEndian, true
	}
	return nil, false
}

// BtfTypeCnt returns the number of types, including the void type at id 0.
func BtfTypeCnt(b *Btf) int {
	if b == nil || b.spec == nil {
		return 0
	}
	return int(b.spec.TypeCnt())
}

// BtfFree releases the table. It is nil-safe and idempotent. A table borrowed
// from an object must not be freed.
func BtfFree(b *Btf) {
	if b == nil {
		return
	}
	b.spec = nil
}

// BpfObjectBTF returns the object's parsed BTF table. The descriptor is
// borrowed: the caller must not free it and must not use it after
// BpfObjectClose.
func BpfObjectBTF(obj *BpfObject) *Btf {
	if obj == nil || obj.btf == nil {
		return nil
	}
	return &Btf{spec: obj.btf}
}

// btfSpec returns the underlying spec for the dump implementation.
func (b *Btf) btfSpec() (*btf.Spec, error) {
	if b == nil || b.spec == nil {
		return nil, &Error{Op: "btf", Errno: unix.EINVAL}
	}
	return b.spec, nil
}
