// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"crypto/sha256"
	"reflect"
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
			if !reflect.DeepEqual(*info, want) || info.ID == 0 {
				t.Errorf("info = %+v, want %+v with an id and no hash", *info, want)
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
	if info.Type != uint32(BPF_PROG_TYPE_XDP) || info.ID != prog.ID || info.Hash != nil {
		t.Errorf("type %d, id %d and hash %x, want the program's %d and %d and no hash", info.Type, info.ID, info.Hash,
			BPF_PROG_TYPE_XDP, prog.ID)
	}
}

// mapHashKernel is Linux 6.18, the first kernel that reports the hash of a
// frozen array map.
const mapHashKernel = 6<<16 | 18<<8

// wantMapHash returns the Hash BpfMapInfoByFD reports for a frozen array
// whose elements are values, each valueSize bytes: from Linux 6.18 the
// SHA-256 hash of all of them, each zero-padded to 8 bytes as the kernel
// stores an array's elements, and nil before.
func wantMapHash(values [][]byte, valueSize int) []byte {
	if getKernelVersion() < mapHashKernel {
		return nil
	}
	stride := (valueSize + 7) &^ 7
	elems := make([]byte, stride*len(values))
	for i, v := range values {
		copy(elems[i*stride:], v)
	}
	sum := sha256.Sum256(elems)
	return sum[:]
}

// checkMapHash requires BpfMapInfoByFD of fd to report want as the hash.
func checkMapHash(t *testing.T, what string, fd int, want []byte) {
	t.Helper()

	info, err := BpfMapInfoByFD(fd)
	mustSucceed(t, "info of "+what, err)
	if !slices.Equal(info.Hash, want) || (want == nil) != (info.Hash == nil) {
		t.Errorf("%s: hash %x, want %x", what, info.Hash, want)
	}
}

// TestBpfMapInfoByFDHash checks the hash BpfMapInfoByFD asks for in its
// second request against SHA-256 computed here: an array of two 12-byte
// values has none until it is frozen and then the hash of its values; a
// frozen hash map has none, because the kernel refuses the request for its
// type with EINVAL. On a kernel before 6.18 no map has a hash. The
// single-request sys.MapInfoByFD, which the buffer and reuse paths call as
// libbpf calls bpf_map_get_info_by_fd once, asks for none.
func TestBpfMapInfoByFDHash(t *testing.T) {
	fd := createInfoMap(t, infoMapCase{BPF_MAP_TYPE_ARRAY, "gobpfgo_hashed", 4, 12, 2, 0, 0})
	values := [][]byte{[]byte("first value!"), []byte("second value")}
	for i, v := range values {
		mustSucceed(t, "update", sys.MapUpdateElem(fd, []byte{byte(i), 0, 0, 0}, v, 0))
	}
	checkMapHash(t, "array before the freeze", fd, nil)
	mustSucceed(t, "freeze", sys.MapFreeze(fd))
	checkMapHash(t, "frozen array", fd, wantMapHash(values, 12))
	single, err := sys.MapInfoByFD(fd)
	mustSucceed(t, "single-request info", err)
	if single.Hash != nil {
		t.Errorf("sys.MapInfoByFD hash = %x, want none", single.Hash)
	}

	hashFD := createInfoMap(t, infoMapCase{BPF_MAP_TYPE_HASH, "gobpfgo_unhashed", 4, 8, 4, 0, 0})
	mustSucceed(t, "freeze the hash map", sys.MapFreeze(hashFD))
	checkMapHash(t, "frozen hash map", hashFD, nil)
}

// TestBpfMapInfoByFDHashLoaded loads map_calls.bpf.o: its .rodata map,
// which the load froze, has the hash of its value, its .data map has none,
// and the object's BTF descriptor has none either: the kernel copies less
// of its info than the hash fields, so no hash is asked for.
func TestBpfMapInfoByFDHashLoaded(t *testing.T) {
	obj := openProg(t, mapCallsObject)
	loadOrSkip(t, obj)

	rodata := findMap(t, obj, ".rodata")
	value := BpfMapInitialValue(rodata)
	checkMapHash(t, ".rodata", BpfMapFD(rodata), wantMapHash([][]byte{value}, int(BpfMapValueSize(rodata))))
	checkMapHash(t, ".data", BpfMapFD(findMap(t, obj, ".data")), nil)
	checkMapHash(t, "the object BTF", obj.btfFD, nil)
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
