// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package bpf_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"syscall"
	"testing"

	"github.com/gobpfgo/gobpfgo/bpf"
	"github.com/gobpfgo/gobpfgo/libbpf"
	"golang.org/x/sys/unix"
)

// enotsupp is the kernel's ENOTSUPP (524), which a kernel before 5.14
// returns for LookupAndDelete on a hash map, and a kernel without a BPF
// trampoline for an freplace attach.
const enotsupp = syscall.Errno(524)

// u32Key and u64Value encode a 4-byte key and an 8-byte value in native byte
// order.
func u32Key(v uint32) []byte {
	return binary.NativeEndian.AppendUint32(nil, v)
}

func u64Value(v uint64) []byte {
	return binary.NativeEndian.AppendUint64(nil, v)
}

// loadObject opens path through the layer and loads it, skipping the test
// when the kernel refuses bpf() with EPERM or EACCES. The Object is closed
// when the test ends.
func loadObject(t *testing.T, path string) *bpf.Object {
	t.Helper()

	obj := openObject(t, path)
	if err := obj.Load(); err != nil {
		skipIfNotPermitted(t, "bpf()", err)
		t.Fatalf("Load %s: %v", path, err)
	}
	return obj
}

// mapKeys walks m with NextKey from the first key and returns the 4-byte keys
// it visits, sorted, stopping at the core ENOENT.
func mapKeys(t *testing.T, m *bpf.Map) []uint32 {
	t.Helper()

	var keys []uint32
	var cur []byte
	for range m.MaxEntries() + 1 {
		next := make([]byte, m.KeySize())
		err := m.NextKey(cur, next)
		if errors.Is(err, syscall.ENOENT) {
			slices.Sort(keys)
			return keys
		}
		if err != nil {
			t.Fatalf("NextKey after %x: %v", cur, err)
		}
		keys = append(keys, binary.NativeEndian.Uint32(next))
		cur = next
	}
	t.Fatalf("walk of %s did not end after %d keys", m.Name(), len(keys))
	return nil
}

// checkValue fails the test unless key holds want in m.
func checkValue(t *testing.T, m *bpf.Map, key uint32, want uint64) {
	t.Helper()

	value := make([]byte, 8)
	if err := m.Lookup(u32Key(key), value, 0); err != nil {
		t.Fatalf("Lookup %d: %v", key, err)
	}
	if got := binary.NativeEndian.Uint64(value); got != want {
		t.Errorf("key %d = %#x, want %#x", key, got, want)
	}
}

// TestMapElemOps loads sanitize_enum64.bpf.o through the layer and runs the
// element operations on its two-entry wide_values hash map: Update with each
// flag, Lookup, a NextKey walk, LookupAndDelete and Delete. The core errors
// carry the kernel errno for an existing key, a missing key and a full map.
// A kernel before 5.14 has no LookupAndDelete for hash maps and returns
// ENOTSUPP, and the key is then removed with Delete. It needs root and skips
// when the kernel refuses bpf() with EPERM or EACCES.
func TestMapElemOps(t *testing.T) {
	obj := loadObject(t, filepath.Join(progsDir, "sanitize_enum64.bpf.o"))
	m := obj.Map("wide_values")
	if m == nil {
		t.Fatal("no wide_values map")
	}

	if keys := mapKeys(t, m); len(keys) != 0 {
		t.Fatalf("keys of the new map = %v, want none", keys)
	}
	for _, u := range []struct {
		key   uint32
		value uint64
		flags uint64
		want  error
	}{
		{1, 0x1111, libbpf.BPF_NOEXIST, nil},
		{1, 0x2222, libbpf.BPF_NOEXIST, syscall.EEXIST},
		{2, 0x2222, libbpf.BPF_EXIST, syscall.ENOENT},
		{2, 0x2222, libbpf.BPF_ANY, nil},
		{3, 0x3333, libbpf.BPF_ANY, syscall.E2BIG},
	} {
		err := m.Update(u32Key(u.key), u64Value(u.value), u.flags)
		if u.want == nil && err != nil || u.want != nil && !errors.Is(err, u.want) {
			t.Errorf("Update %d with flags %d = %v, want %v", u.key, u.flags, err, u.want)
		}
	}
	checkValue(t, m, 1, 0x1111)
	checkValue(t, m, 2, 0x2222)
	if keys := mapKeys(t, m); !slices.Equal(keys, []uint32{1, 2}) {
		t.Errorf("keys = %v, want [1 2]", keys)
	}

	value := make([]byte, 8)
	switch err := m.LookupAndDelete(u32Key(1), value, 0); {
	case errors.Is(err, enotsupp):
		t.Logf("LookupAndDelete on a hash map: %v; deleting key 1 instead", err)
		if err := m.Delete(u32Key(1), 0); err != nil {
			t.Fatalf("Delete 1: %v", err)
		}
	case err != nil:
		t.Fatalf("LookupAndDelete 1: %v", err)
	case binary.NativeEndian.Uint64(value) != 0x1111:
		t.Errorf("LookupAndDelete 1 = %x, want 0x1111", value)
	}
	if err := m.Lookup(u32Key(1), value, 0); !errors.Is(err, syscall.ENOENT) {
		t.Errorf("Lookup 1 after its delete = %v, want ENOENT", err)
	}

	if err := m.Delete(u32Key(2), 0); err != nil {
		t.Fatalf("Delete 2: %v", err)
	}
	if err := m.Delete(u32Key(2), 0); !errors.Is(err, syscall.ENOENT) {
		t.Errorf("Delete 2 twice = %v, want ENOENT", err)
	}
	if keys := mapKeys(t, m); len(keys) != 0 {
		t.Errorf("keys after the deletes = %v, want none", keys)
	}
}

// TestMapSetInitialValueLoad sets a new .data initial value for
// global_data.bpf.o through the layer before Load, with other data_magic and
// data_counter values. After Load the map holds the new value, a second
// SetInitialValue is the core EBUSY, and InitialValue returns the map's
// memory: a data_counter written into it is what a lookup returns, and
// handle_global, attached to do_sys_openat2, counts on from it. It needs
// root and skips when the kernel refuses bpf() or the kprobe with EPERM or
// EACCES.
func TestMapSetInitialValueLoad(t *testing.T) {
	const (
		newMagic    = 0x0102030405060708
		newCounter  = 5000
		liveCounter = 9000
	)
	obj := openObject(t, globalDataObject)
	data := obj.Map(".data")
	if data == nil {
		t.Fatal("no .data map")
	}
	value := bytes.Clone(data.InitialValue())
	binary.NativeEndian.PutUint64(value[0:], newMagic)
	binary.NativeEndian.PutUint64(value[8:], newCounter)
	if err := data.SetInitialValue(value); err != nil {
		t.Fatalf("SetInitialValue: %v", err)
	}

	if err := obj.Load(); err != nil {
		skipIfNotPermitted(t, "bpf()", err)
		t.Fatalf("Load: %v", err)
	}
	loaded := make([]byte, data.ValueSize())
	if err := data.Lookup(u32Key(0), loaded, 0); err != nil {
		t.Fatalf("Lookup .data: %v", err)
	}
	if !bytes.Equal(loaded, value) {
		t.Errorf(".data after Load = %x, want %x", loaded, value)
	}
	checkCoreErrno(t, "SetInitialValue after Load", data.SetInitialValue(value), syscall.EBUSY)

	live := data.InitialValue()
	if !bytes.Equal(live, value) {
		t.Fatalf(".data initial value after Load = %x, want %x", live, value)
	}
	binary.NativeEndian.PutUint64(live[8:], liveCounter)
	if err := data.Lookup(u32Key(0), loaded, 0); err != nil {
		t.Fatalf("Lookup .data after the write: %v", err)
	}
	if got := binary.NativeEndian.Uint64(loaded[8:]); got != liveCounter {
		t.Errorf("data_counter after the write through InitialValue = %d, want %d", got, liveCounter)
	}

	link, err := obj.Program("handle_global").AttachKprobe(false, "do_sys_openat2")
	if err != nil {
		skipIfNotPermitted(t, "kprobe attach", err)
		t.Fatalf("AttachKprobe: %v", err)
	}
	defer link.Destroy()
	triggerOpen(t)

	if err := data.Lookup(u32Key(0), loaded, 0); err != nil {
		t.Fatalf("Lookup .data after the open: %v", err)
	}
	if got := binary.NativeEndian.Uint64(loaded[0:]); got != newMagic {
		t.Errorf("data_magic = %#x, want %#x", got, uint64(newMagic))
	}
	if got := binary.NativeEndian.Uint64(loaded[8:]); got <= liveCounter {
		t.Errorf("data_counter = %d, want more than %d", got, liveCounter)
	}
}

const (
	mapAttrsObject = progsDir + "/map_attrs.bpf.o"
	mapInMapObject = progsDir + "/map_in_map.bpf.o"
)

// TestMapDefinitionSetters runs the map definition setters of the layer on
// map_attrs.bpf.o before the prepare, where each succeeds, and checks that
// the accessors return the definitions' values after the open and the set
// ones after each setter: the maximum number of entries, map_extra, the
// NUMA node and autocreate. A .maps definition is no struct_ops map, so it
// is not marked for autoattach and SetAutoattach is the core EINVAL.
func TestMapDefinitionSetters(t *testing.T) {
	t.Parallel()

	obj := openObject(t, mapAttrsObject)
	numa, numaFar, bloom := obj.Map("numa"), obj.Map("numa_far"), obj.Map("bloom")
	if numa == nil || numaFar == nil || bloom == nil {
		t.Fatalf("Map(numa) = %v, Map(numa_far) = %v, Map(bloom) = %v", numa, numaFar, bloom)
	}
	if numa.MaxEntries() != 4 || numa.NumaNode() != 0 || numaFar.NumaNode() != 3 || bloom.MapExtra() != 3 {
		t.Errorf("at open: numa max entries %d, NUMA nodes %d and %d, bloom map_extra %d, want 4, 0, 3 and 3",
			numa.MaxEntries(), numa.NumaNode(), numaFar.NumaNode(), bloom.MapExtra())
	}
	for _, m := range obj.Maps() {
		if !m.Autocreate() || m.Autoattach() {
			t.Errorf("%s at open: autocreate %v, autoattach %v, want true and false", m.Name(), m.Autocreate(), m.Autoattach())
		}
	}

	if err := numa.SetMaxEntries(8); err != nil {
		t.Fatalf("SetMaxEntries: %v", err)
	}
	if err := numaFar.SetNumaNode(1); err != nil {
		t.Fatalf("SetNumaNode: %v", err)
	}
	if err := bloom.SetMapExtra(4); err != nil {
		t.Fatalf("SetMapExtra: %v", err)
	}
	if numa.MaxEntries() != 8 || numaFar.NumaNode() != 1 || bloom.MapExtra() != 4 {
		t.Errorf("after the sets: numa max entries %d, numa_far NUMA node %d, bloom map_extra %d, want 8, 1 and 4",
			numa.MaxEntries(), numaFar.NumaNode(), bloom.MapExtra())
	}
	for _, autocreate := range []bool{false, true} {
		if err := bloom.SetAutocreate(autocreate); err != nil {
			t.Fatalf("SetAutocreate(%v): %v", autocreate, err)
		}
		if got := bloom.Autocreate(); got != autocreate {
			t.Errorf("Autocreate = %v after SetAutocreate(%v)", got, autocreate)
		}
	}
	checkCoreErrno(t, "SetAutoattach on a .maps definition", numa.SetAutoattach(true), syscall.EINVAL)
}

// TestMapDefinitionSettersLoad loads map_attrs.bpf.o after the layer set
// numa's maximum number of entries and bloom's map_extra and left far_arena
// out with SetAutocreate: the kernel created numa and bloom with the set
// values, and far_arena reports no autocreate. After the load each setter
// is the core EBUSY. A kernel without bloom filters, before Linux 5.16,
// gets neither bloom filter, and the map_extra check is skipped. It needs
// root.
func TestMapDefinitionSettersLoad(t *testing.T) {
	obj := openObject(t, mapAttrsObject)
	numa, bloom, far := obj.Map("numa"), obj.Map("bloom"), obj.Map("far_arena")
	hasBloom := kernelEnumHas(t, "bpf_map_type", "BPF_MAP_TYPE_BLOOM_FILTER")
	leftOut := []*bpf.Map{far}
	if !hasBloom {
		leftOut = append(leftOut, bloom, obj.Map("bloom_ulong"))
	}
	for _, m := range leftOut {
		if err := m.SetAutocreate(false); err != nil {
			t.Fatalf("SetAutocreate(false) on %s: %v", m.Name(), err)
		}
	}
	if err := numa.SetMaxEntries(8); err != nil {
		t.Fatalf("SetMaxEntries: %v", err)
	}
	if err := bloom.SetMapExtra(4); err != nil {
		t.Fatalf("SetMapExtra: %v", err)
	}
	if err := obj.Load(); err != nil {
		skipIfNotPermitted(t, "bpf()", err)
		t.Fatalf("Load: %v", err)
	}

	if got := fdinfo(t, numa.FD())["max_entries"]; got != "8" {
		t.Errorf("kernel max_entries of numa = %q, want 8", got)
	}
	if hasBloom {
		if got := fdinfo(t, bloom.FD())["map_extra"]; got != "0x4" {
			t.Errorf("kernel map_extra of bloom = %q, want 0x4", got)
		}
	}
	if far.Autocreate() {
		t.Error("far_arena reports autocreate after SetAutocreate(false)")
	}

	for name, err := range map[string]error{
		"SetMaxEntries": numa.SetMaxEntries(16),
		"SetMapExtra":   bloom.SetMapExtra(5),
		"SetNumaNode":   numa.SetNumaNode(0),
		"SetAutocreate": far.SetAutocreate(true),
	} {
		checkCoreErrno(t, name+" after Load", err, syscall.EBUSY)
	}
}

// TestMapAutoattach checks the autoattach mark of a struct_ops map of
// struct_ops_link.bpf.o, which the open sets: SetAutoattach clears and sets
// it again, and the map of the object's .bss is not marked and refuses
// the mark with the core EINVAL.
func TestMapAutoattach(t *testing.T) {
	t.Parallel()

	obj := openObject(t, structOpsLinkObject)
	cc, bss := obj.Map("gobpfgo_cc_link"), obj.Map("struct_o.bss")
	if cc == nil || bss == nil {
		t.Fatalf("Map(gobpfgo_cc_link) = %v, Map(struct_o.bss) = %v", cc, bss)
	}
	if !cc.Autoattach() || bss.Autoattach() {
		t.Errorf("Autoattach at open: struct_ops %v, .bss %v, want true and false", cc.Autoattach(), bss.Autoattach())
	}
	for _, autoattach := range []bool{false, true} {
		if err := cc.SetAutoattach(autoattach); err != nil {
			t.Fatalf("SetAutoattach(%v): %v", autoattach, err)
		}
		if got := cc.Autoattach(); got != autoattach {
			t.Errorf("Autoattach = %v after SetAutoattach(%v)", got, autoattach)
		}
	}
	checkCoreErrno(t, "SetAutoattach on .bss", bss.SetAutoattach(true), syscall.EINVAL)
}

// TestMapInnerMap checks the inner map of map_in_map.bpf.o's outer_array
// before the load: InnerMap returns a Map of the template the definition
// gives, an array of one 4-byte value, that is not one of the Object's
// Maps and has no descriptor, and a SetMaxEntries on it shows in the next
// InnerMap, which wraps the same core map. A map that is not a map-in-map
// is the core EINVAL for InnerMap and SetInnerMapFD. SetInnerMapFD, which
// does not check the descriptor, takes one of /dev/null and drops the
// inner map, so InnerMap returns nil and no error, and a second
// SetInnerMapFD is EINVAL. After Close the inner Map follows the Object:
// InnerMap and its setters return ErrClosed and its accessors zero.
func TestMapInnerMap(t *testing.T) {
	t.Parallel()

	obj, err := bpf.OpenFile(mapInMapObject, nil)
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	defer obj.Close()
	outer, result := obj.Map("outer_array"), obj.Map("result")

	inner, err := outer.InnerMap()
	if err != nil || inner == nil {
		t.Fatalf("InnerMap = %v, %v, want the inner map", inner, err)
	}
	if inner.Name() != "outer_array.inner" || inner.Type() != libbpf.BPF_MAP_TYPE_ARRAY ||
		inner.MaxEntries() != 1 || inner.ValueSize() != 4 || inner.FD() != -1 {
		t.Errorf("inner map %q: type %d, max entries %d, value size %d, FD %d, want outer_array.inner, an array of one 4-byte value and -1",
			inner.Name(), inner.Type(), inner.MaxEntries(), inner.ValueSize(), inner.FD())
	}
	for _, m := range obj.Maps() {
		if m.Name() == inner.Name() {
			t.Errorf("Maps lists the inner map %s", m.Name())
		}
	}
	if err := inner.SetMaxEntries(2); err != nil {
		t.Fatalf("SetMaxEntries on the inner map: %v", err)
	}
	if again, err := outer.InnerMap(); err != nil || again.MaxEntries() != 2 {
		t.Errorf("a second InnerMap = %v, %v, want max entries 2", again, err)
	}

	if m, err := result.InnerMap(); m != nil {
		t.Errorf("InnerMap of an array = %v, want nil", m)
	} else {
		checkCoreErrno(t, "InnerMap of an array", err, syscall.EINVAL)
	}
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatalf("open %s: %v", os.DevNull, err)
	}
	defer devNull.Close()
	fd := int(devNull.Fd())
	checkCoreErrno(t, "SetInnerMapFD of an array", result.SetInnerMapFD(fd), syscall.EINVAL)

	if err := outer.SetInnerMapFD(fd); err != nil {
		t.Fatalf("SetInnerMapFD: %v", err)
	}
	if m, err := outer.InnerMap(); m != nil || err != nil {
		t.Errorf("InnerMap after SetInnerMapFD = %v, %v, want nil and no error", m, err)
	}
	checkCoreErrno(t, "a second SetInnerMapFD", outer.SetInnerMapFD(fd), syscall.EINVAL)

	obj.Close()
	if m, err := outer.InnerMap(); m != nil || !errors.Is(err, bpf.ErrClosed) {
		t.Errorf("InnerMap after Close = %v, %v, want nil and ErrClosed", m, err)
	}
	if err := inner.SetMaxEntries(3); !errors.Is(err, bpf.ErrClosed) {
		t.Errorf("SetMaxEntries on the inner map after Close = %v, want ErrClosed", err)
	}
	if inner.Name() != "" || inner.MaxEntries() != 0 {
		t.Errorf("inner map after Close: name %q, max entries %d, want zero values", inner.Name(), inner.MaxEntries())
	}
}

// TestMapSetInnerMapFDLoad gives map_in_map.bpf.o's outer_array an array
// of one 8-byte value as its inner map template with SetInnerMapFD and
// loads the object: outer_array then takes such an array and the kernel
// refuses the definition's 4-byte one with EINVAL. outer_hash, created from
// its definition's inner map, has none left after the load, so InnerMap
// returns nil and no error, and SetInnerMapFD is the core EINVAL. It needs
// root.
func TestMapSetInnerMapFDLoad(t *testing.T) {
	template := newArrayFD(t, "gobpfgo_tmpl8", 8)
	obj := openObject(t, mapInMapObject)
	outerArray, outerHash := obj.Map("outer_array"), obj.Map("outer_hash")
	if err := outerArray.SetInnerMapFD(template); err != nil {
		t.Fatalf("SetInnerMapFD: %v", err)
	}
	if err := obj.Load(); err != nil {
		skipIfNotPermitted(t, "bpf()", err)
		t.Fatalf("Load: %v", err)
	}

	wide, narrow := newArrayFD(t, "gobpfgo_inner8", 8), newArrayFD(t, "gobpfgo_inner4", 4)
	if err := outerArray.Update(u32Key(0), u32Key(uint32(wide)), libbpf.BPF_ANY); err != nil {
		t.Errorf("insert an array of the set shape: %v", err)
	}
	if err := outerArray.Update(u32Key(1), u32Key(uint32(narrow)), libbpf.BPF_ANY); !errors.Is(err, syscall.EINVAL) {
		t.Errorf("insert an array of the definition's shape = %v, want EINVAL", err)
	}

	if m, err := outerHash.InnerMap(); m != nil || err != nil {
		t.Errorf("InnerMap of outer_hash after Load = %v, %v, want nil and no error", m, err)
	}
	checkCoreErrno(t, "SetInnerMapFD after Load", outerHash.SetInnerMapFD(template), syscall.EINVAL)
}

// newArrayFD creates an array map of one valueSize-byte value through the
// core and closes it when the test ends. It skips the test when the kernel
// refuses bpf() with EPERM or EACCES.
func newArrayFD(t *testing.T, name string, valueSize uint32) int {
	t.Helper()

	fd, err := libbpf.BpfMapCreate(libbpf.BPF_MAP_TYPE_ARRAY, name, 4, valueSize, 1, nil)
	if err != nil {
		skipIfNotPermitted(t, "map create", err)
		t.Fatalf("create %s: %v", name, err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	return fd
}

// TestMapInfoLoad checks that Info forwards FD to the core: before Load the
// map has no descriptor and Info returns exactly the core's error for -1,
// the kernel's EBADFD; after Load it returns what libbpf.BpfMapInfoByFD
// reports for the descriptor, counts' name and sizes, and the .rodata map's
// hash too; and a map the Load did not create holds a placeholder, which the
// kernel refuses with EINVAL.
func TestMapInfoLoad(t *testing.T) {
	obj := openObject(t, mapCallsObject)
	counts, events := obj.Map("counts"), obj.Map("events")
	info, err := counts.Info()
	if _, coreErr := libbpf.BpfMapInfoByFD(-1); info != nil || coreErr == nil || !reflect.DeepEqual(err, coreErr) {
		t.Errorf("Info before Load = %+v, %v, want nil and the core's %v", info, err, coreErr)
	}
	if err := events.SetAutocreate(false); err != nil {
		t.Fatalf("SetAutocreate: %v", err)
	}
	if err := obj.Load(); err != nil {
		skipIfNotPermitted(t, "bpf()", err)
		t.Fatalf("Load: %v", err)
	}

	info, err = counts.Info()
	want, coreErr := libbpf.BpfMapInfoByFD(counts.FD())
	if err != nil || coreErr != nil || !reflect.DeepEqual(info, want) {
		t.Errorf("Info = %+v, %v, want the core's %+v, %v", info, err, want, coreErr)
	}
	if info != nil && (info.Name != "counts" || info.KeySize != 4 || info.ValueSize != 8 || info.MaxEntries != 4) {
		t.Errorf("Info = %+v, want counts with 4 entries of 4-byte keys and 8-byte values", info)
	}
	rodata := obj.Map(".rodata")
	info, err = rodata.Info()
	want, coreErr = libbpf.BpfMapInfoByFD(rodata.FD())
	if err != nil || coreErr != nil || !reflect.DeepEqual(info, want) {
		t.Errorf(".rodata Info = %+v, %v, want the core's %+v, %v", info, err, want, coreErr)
	}
	_, err = events.Info()
	checkCoreErrno(t, "Info of a map the Load did not create", err, syscall.EINVAL)
}

// TestMapConcurrentLookup runs the element operations of one loaded map from
// several goroutines at once, the concurrency Map documents, and requires
// each lookup to see the value the map holds. It needs root to load.
func TestMapConcurrentLookup(t *testing.T) {
	obj := loadObject(t, mapCallsObject)
	counts := obj.Map("counts")
	if err := counts.Update(u32Key(1), u64Value(7), libbpf.BPF_ANY); err != nil {
		t.Fatalf("Update: %v", err)
	}

	const goroutines, rounds = 8, 100
	var wg sync.WaitGroup
	errs := make(chan error, goroutines)
	for range goroutines {
		wg.Go(func() {
			value := make([]byte, 8)
			for range rounds {
				if err := counts.Lookup(u32Key(1), value, 0); err != nil {
					errs <- err
					return
				}
				if got := binary.NativeEndian.Uint64(value); got != 7 {
					errs <- fmt.Errorf("value = %d, want 7", got)
					return
				}
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("concurrent Lookup: %v", err)
	}
}
