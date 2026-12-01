// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"slices"
	"strconv"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// infoMapCase is a map BpfMapCreate makes for the info tests.
type infoMapCase struct {
	mapType                        BpfMapType
	name                           string
	keySize, valueSize, maxEntries uint32
	flags                          uint32
	extra                          uint64
}

// createInfoMap creates the map of tc, closed when the test ends, skipping
// when the kernel has no maps of its type or bpf() is not permitted.
func createInfoMap(t *testing.T, tc infoMapCase) int {
	t.Helper()

	skipWithoutMapType(t, tc.mapType)
	opts := NewBpfMapCreateOpts()
	opts.MapFlags, opts.MapExtra = tc.flags, tc.extra
	fd, err := BpfMapCreate(tc.mapType, tc.name, tc.keySize, tc.valueSize, tc.maxEntries, opts)
	if err != nil {
		skipIfNotPermitted(t, err)
		t.Fatalf("create %s: %v", tc.name, err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	return fd
}

// fdinfoUint returns the number the map fdinfo info prints for key, in
// decimal or with a 0x prefix, and whether it prints the key at all.
func fdinfoUint(t *testing.T, info map[string]string, key string) (uint64, bool) {
	t.Helper()

	text, ok := info[key]
	if !ok {
		return 0, false
	}
	v, err := strconv.ParseUint(text, 0, 64)
	if err != nil {
		t.Fatalf("fdinfo %s %q: %v", key, text, err)
	}
	return v, true
}

// checkInfoAgainstFdinfo compares info with the kernel's fdinfo of fd,
// which prints the type, sizes, flags and id of a map, and its map_extra
// from Linux 5.16 on.
func checkInfoAgainstFdinfo(t *testing.T, fd int, info *BpfMapInfo) {
	t.Helper()

	fields := fdinfo(t, fd)
	for key, got := range map[string]uint64{
		"map_type":    uint64(info.Type),
		"key_size":    uint64(info.KeySize),
		"value_size":  uint64(info.ValueSize),
		"max_entries": uint64(info.MaxEntries),
		"map_flags":   uint64(info.MapFlags),
		"map_id":      uint64(info.ID),
		"map_extra":   info.MapExtra,
	} {
		want, ok := fdinfoUint(t, fields, key)
		if !ok && key == "map_extra" {
			continue
		}
		if !ok || got != want {
			t.Errorf("%s = %d, fdinfo has %q", key, got, fields[key])
		}
	}
}

// TestBpfMapInfoByFDCreated creates an array, a hash without
// preallocation and a bloom filter with map_extra, and checks what
// BpfMapInfoByFD reports for each against what the map was created with
// and against the kernel's fdinfo: the type, sizes, flags, name, id and
// map_extra, and 0 for the BTF, struct_ops and offload fields of a map
// created without them.
func TestBpfMapInfoByFDCreated(t *testing.T) {
	for _, tc := range []infoMapCase{
		{BPF_MAP_TYPE_ARRAY, "gobpfgo_array", 4, 8, 4, unix.BPF_F_MMAPABLE, 0},
		{BPF_MAP_TYPE_HASH, "gobpfgo_hash", 8, 16, 32, unix.BPF_F_NO_PREALLOC, 0},
		{BPF_MAP_TYPE_BLOOM_FILTER, "gobpfgo_bloom", 0, 4, 16, 0, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fd := createInfoMap(t, tc)
			info, err := BpfMapInfoByFD(fd)
			mustSucceed(t, "BpfMapInfoByFD", err)

			want := BpfMapInfo{
				Type:       uint32(tc.mapType),
				ID:         info.ID,
				KeySize:    tc.keySize,
				ValueSize:  tc.valueSize,
				MaxEntries: tc.maxEntries,
				MapFlags:   tc.flags,
				Name:       tc.name,
				MapExtra:   tc.extra,
			}
			if *info != want || info.ID == 0 {
				t.Errorf("info = %+v, want %+v with an id", *info, want)
			}
			checkInfoAgainstFdinfo(t, fd, info)
		})
	}
}

// structOpsBtfVmlinuxIDKernel is Linux 6.9, the first kernel that reports
// the BTF object of a struct_ops map's value type.
const structOpsBtfVmlinuxIDKernel = 6<<16 | 9<<8

// TestBpfMapInfoByFDStructOps loads struct_ops.bpf.o, which registers
// nothing until an attach, and checks the struct_ops fields of each of its
// struct_ops maps against the kernel: the value type is the kernel's
// bpf_struct_ops_tcp_congestion_ops, and BtfVmlinuxID is the id of the
// vmlinux BTF object, which holds it, from Linux 6.9 on and 0 before.
func TestBpfMapInfoByFDStructOps(t *testing.T) {
	requireTCPStructOps(t)
	obj := openProg(t, structOpsMapObject)
	loadOrSkip(t, obj)

	wantVmlinuxID := uint32(0)
	if getKernelVersion() >= structOpsBtfVmlinuxIDKernel {
		wantVmlinuxID = vmlinuxBTFObjID(t)
	}
	for _, name := range []string{"gobpfgo_cc", "gobpfgo_cc_fl"} {
		info, err := BpfMapInfoByFD(BpfMapFD(findMap(t, obj, name)))
		mustSucceed(t, "info of "+name, err)
		valueType := kernelTypeName(t, info.BtfVmlinuxValueTypeID)
		if info.Type != uint32(BPF_MAP_TYPE_STRUCT_OPS) || valueType != structOpsValuePrefix+"tcp_congestion_ops" ||
			info.BtfVmlinuxID != wantVmlinuxID {
			t.Errorf("%s: type %d, value type %q, vmlinux BTF id %d, want %d, %q and %d", name, info.Type, valueType,
				info.BtfVmlinuxID, BPF_MAP_TYPE_STRUCT_OPS, structOpsValuePrefix+"tcp_congestion_ops", wantVmlinuxID)
		}
	}
}

// TestBpfMapInfoByFDProgram checks that BpfMapInfoByFD does not check the
// kind of the BPF object, as libbpf does not: the kernel fills a program
// descriptor's info, whose type and id come first as a map's do, so the
// result holds the program's type and id with no error.
func TestBpfMapInfoByFDProgram(t *testing.T) {
	obj := openProg(t, mapCallsObject)
	loadOrSkip(t, obj)
	plain := findProgram(t, obj, "xdp_plain")
	prog, err := sys.ProgInfoByFD(BpfProgramFD(plain))
	mustSucceed(t, "xdp_plain info", err)

	info, err := BpfMapInfoByFD(BpfProgramFD(plain))
	mustSucceed(t, "BpfMapInfoByFD of xdp_plain", err)
	if info.Type != uint32(BPF_PROG_TYPE_XDP) || info.ID != prog.ID {
		t.Errorf("type %d and id %d, want the program's %d and %d", info.Type, info.ID, BPF_PROG_TYPE_XDP, prog.ID)
	}
}

// progMapIDs returns the ids of the maps the kernel lists for the program
// descriptor fd.
func progMapIDs(t *testing.T, fd int) []uint32 {
	t.Helper()

	info, err := sys.ProgInfoByFD(fd)
	mustSucceed(t, "program info", err)
	return info.MapIDs
}

// mapIDOf returns the kernel id of the map descriptor fd.
func mapIDOf(t *testing.T, fd int) uint32 {
	t.Helper()

	info, err := BpfMapInfoByFD(fd)
	mustSucceed(t, "map info", err)
	return info.ID
}

// TestBpfProgBindMap binds maps to xdp_plain of map_calls.bpf.o, which the
// load bound to the two read-only data maps only: counts, which no program
// uses, is listed after them, a second bind of it changes nothing, and an
// array of no object stays listed after its last descriptor is closed,
// because the program holds it.
func TestBpfProgBindMap(t *testing.T) {
	obj := openProg(t, mapCallsObject)
	loadOrSkip(t, obj)
	plain := BpfProgramFD(findProgram(t, obj, "xdp_plain"))
	want := rodataMapIDs(t, obj)

	counts := BpfMapFD(findMap(t, obj, "counts"))
	want = append(want, mapIDOf(t, counts))
	for range 2 {
		mustSucceed(t, "bind counts", BpfProgBindMap(plain, counts))
		if got := progMapIDs(t, plain); !slices.Equal(got, want) {
			t.Errorf("map ids after binding counts %v, want %v", got, want)
		}
	}

	array, err := BpfMapCreate(BPF_MAP_TYPE_ARRAY, "gobpfgo_bound", 4, 4, 1, nil)
	mustSucceed(t, "create an array", err)
	want = append(want, mapIDOf(t, array))
	bindErr := BpfProgBindMap(plain, array)
	unix.Close(array)
	mustSucceed(t, "bind the array", bindErr)
	if got := progMapIDs(t, plain); !slices.Equal(got, want) {
		t.Errorf("map ids after binding the array and closing it %v, want %v", got, want)
	}
}

// TestBpfProgBindMapClone binds the read-only data maps the clone of
// xdp_plain lacks, the bind libbpf's clone leaves to its caller: the clone
// lists no map until then and both after.
func TestBpfProgBindMapClone(t *testing.T) {
	obj := openProg(t, mapCallsObject)
	loadOrSkip(t, obj)
	clone, err := cloneUntilEnd(t, findProgram(t, obj, "xdp_plain"), nil)
	mustSucceed(t, "clone xdp_plain", err)
	if got := progMapIDs(t, clone); len(got) != 0 {
		t.Fatalf("clone map ids %v, want none", got)
	}

	for _, name := range []string{".rodata", ".rodata.custom"} {
		mustSucceed(t, "bind "+name, BpfProgBindMap(clone, BpfMapFD(findMap(t, obj, name))))
	}
	if got, want := progMapIDs(t, clone), rodataMapIDs(t, obj); !slices.Equal(got, want) {
		t.Errorf("clone map ids after the binds %v, want the read-only data maps %v", got, want)
	}
}

// TestBpfProgBindMapRefused checks the refusals that need a loaded program:
// the kernel takes the program descriptor first, so a map in its place is
// EINVAL, then the map, so a program in its place is EINVAL and -1 EBADF.
// The program's maps do not change.
func TestBpfProgBindMapRefused(t *testing.T) {
	obj := openProg(t, mapCallsObject)
	loadOrSkip(t, obj)
	plain := BpfProgramFD(findProgram(t, obj, "xdp_plain"))
	counts := BpfMapFD(findMap(t, obj, "counts"))
	want := progMapIDs(t, plain)

	for _, tc := range []struct {
		name          string
		progFD, mapFD int
		errno         unix.Errno
	}{
		{"a map as the program", counts, counts, unix.EINVAL},
		{"a program as the map", plain, plain, unix.EINVAL},
		{"map -1", plain, -1, unix.EBADF},
	} {
		checkFDCallError(t, tc.name, BpfProgBindMap(tc.progFD, tc.mapFD), "bpf_prog_bind_map", tc.errno)
	}
	if got := progMapIDs(t, plain); !slices.Equal(got, want) {
		t.Errorf("map ids after the refused binds %v, want %v", got, want)
	}
}
