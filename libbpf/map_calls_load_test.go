// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"slices"
	"strings"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// mcReuseEntries is the size of the array BpfMapReuseFD gives counts.
const mcReuseEntries = 8

// TestMapCallsOracleMaxEntries runs the size case of the map-calls
// scenario: the sets before the prepare, EBUSY after it with the sizes
// kept, the sizes the kernel created, which are the ones set, and EBUSY
// after the load. It compares every step with libbpf's.
func TestMapCallsOracleMaxEntries(t *testing.T) {
	want := readMapCallsOracle(t).MaxEntries
	skipOtherPageSize(t, want.PageSize)

	obj, got := mcOpenSets(t, want)
	counts, events := BpfObjectFindMapByName(obj, "counts"), BpfObjectFindMapByName(obj, "events")
	got.PrepareErrno = prepareOrSkip(t, obj)
	got.PreparedArray = mcSetOf(counts, want.PreparedArray.Value)
	got.PreparedRingbuf = mcSetOf(events, want.PreparedRingbuf.Value)
	got.Kernel = map[string]uint32{"counts": kernelMaxEntries(t, counts), "events": kernelMaxEntries(t, events)}
	got.LoadErrno = errno32(BpfObjectLoad(obj))
	got.LoadedArray = mcSetOf(counts, want.LoadedArray.Value)
	compareOracle(t, "max_entries", got, want)
}

// kernelMaxEntries returns the max_entries the kernel reports for the
// created map m.
func kernelMaxEntries(t *testing.T, m *BpfMap) uint32 {
	t.Helper()

	info, err := sys.MapInfoByFD(BpfMapFD(m))
	if err != nil {
		t.Fatalf("%s info: %v", BpfMapName(m), err)
	}
	return info.MaxEntries
}

// TestMapCallsOracleReuse runs the reuse case of the map-calls scenario:
// BpfMapReuseFD gives counts the kernel's array of mcReuseEntries entries,
// whose name and size the map takes, and a set after it is EBUSY. It
// compares the steps with libbpf's.
func TestMapCallsOracleReuse(t *testing.T) {
	want := readMapCallsOracle(t).Reuse

	fd, err := BpfMapCreate(BPF_MAP_TYPE_ARRAY, "mc_reuse", 4, 8, mcReuseEntries, nil)
	skipIfNotPermitted(t, err)
	mustSucceed(t, "create array", err)
	t.Cleanup(func() { unix.Close(fd) })

	obj := openProg(t, mapCallsObject)
	counts := BpfObjectFindMapByName(obj, "counts")
	got := mcReuse{ReuseErrno: errno32(BpfMapReuseFD(counts, fd))}
	got.Name, got.MaxEntries = BpfMapName(counts), BpfMapMaxEntries(counts)
	got.Set = mcSetOf(counts, want.Set.Value)
	compareOracle(t, "reuse", got, want)
}

// mcBindOf loads obj and then xdp_manual, and records each step's errno,
// the warning it printed and the kernel names of the maps the kernel lists
// for each program, as bind_maps_json prints them.
func mcBindOf(t *testing.T, obj *BpfObject, got mcBind) mcBind {
	t.Helper()

	var err error
	got.LoadWarning = firstWarning(capturePrints(t, func() { err = BpfObjectLoad(obj) }))
	skipIfNotPermitted(t, err)
	got.LoadErrno = errno32(err)
	got.XdpRodata = progMapNames(t, obj, findProgram(t, obj, "xdp_rodata"))
	got.XdpPlain = progMapNames(t, obj, findProgram(t, obj, "xdp_plain"))

	manual := findProgram(t, obj, "xdp_manual")
	got.ManualLoadWarning = firstWarning(capturePrints(t, func() { err = BpfProgramLoad(manual) }))
	got.ManualLoadErrno = errno32(err)
	got.XdpManual = progMapNames(t, obj, manual)
	return got
}

// firstWarning returns the first LIBBPF_WARN message of msgs without
// libbpf's prefix and newline, as the oracle's capture keeps it, or "".
func firstWarning(msgs []printedMsg) string {
	for _, m := range msgs {
		if m.Level == LIBBPF_WARN {
			return strings.TrimSuffix(strings.TrimPrefix(m.Msg, "libbpf: "), "\n")
		}
	}
	return ""
}

// progMapNames returns the kernel names of the maps the kernel lists for p,
// in the kernel's order, found among the maps of obj; a map the object does
// not have is "". A program without a descriptor has none.
func progMapNames(t *testing.T, obj *BpfObject, p *BpfProgram) []string {
	t.Helper()

	names := []string{}
	if BpfProgramFD(p) < 0 {
		return names
	}
	info, err := sys.ProgInfoByFD(BpfProgramFD(p))
	if err != nil {
		t.Fatalf("%s info: %v", BpfProgramName(p), err)
	}
	byID := make(map[uint32]string)
	for _, m := range obj.maps {
		if mi, err := sys.MapInfoByFD(m.fd); err == nil {
			byID[mi.ID] = mi.Name
		}
	}
	for _, id := range info.MapIDs {
		names = append(names, byID[id])
	}
	return names
}

// TestMapCallsOracleBind runs the bind case of the map-calls scenario: the
// load binds the .rodata and .rodata.custom maps, and not .data, to
// xdp_rodata, which reads .rodata and .data, to xdp_plain, which uses no
// map, and to xdp_manual when BpfProgramLoad loads it, without a warning. It compares the errnos, the warnings and each program's maps
// with libbpf's.
func TestMapCallsOracleBind(t *testing.T) {
	want := readMapCallsOracle(t).Bind

	obj := openProg(t, mapCallsObject)
	compareOracle(t, "bind", mcBindOf(t, obj, mcBind{}), want)
}

// TestMapCallsOracleBindRefused runs the refused bind case of the
// map-calls scenario: with the .rodata map not created and xdp_rodata not
// loaded, the bind of .rodata to each program the load and BpfProgramLoad
// load gets the kernel's EINVAL for the map's placeholder descriptor and
// prints libbpf's warning, .rodata.custom is still bound, and the loads
// succeed. It compares the steps
// with libbpf's.
func TestMapCallsOracleBindRefused(t *testing.T) {
	want := readMapCallsOracle(t).BindRefused

	obj := openProg(t, mapCallsObject)
	got := mcBind{
		AutocreateErrno: errno32(BpfMapSetAutocreate(BpfObjectFindMapByName(obj, ".rodata"), false)),
		AutoloadErrno:   errno32(BpfProgramSetAutoload(findProgram(t, obj, "xdp_rodata"), false)),
	}
	compareOracle(t, "bind_refused", mcBindOf(t, obj, got), want)
}

// rodataMapIDs returns the kernel ids of the loaded .rodata and
// .rodata.custom maps of map_calls.bpf.o, the maps the load binds.
func rodataMapIDs(t *testing.T, obj *BpfObject) []uint32 {
	t.Helper()
	return []uint32{objectMapID(t, obj, ".rodata"), objectMapID(t, obj, ".rodata.custom")}
}

// TestRodataBoundAfterClose checks what the bind is for: once
// BpfObjectClose closed every descriptor of the object, xdp_plain, whose
// code uses no map, still holds both read-only data maps, so the kernel
// keeps listing their ids for it.
func TestRodataBoundAfterClose(t *testing.T) {
	obj := openProg(t, mapCallsObject)
	loadOrSkip(t, obj)
	want := rodataMapIDs(t, obj)
	plain, err := unix.Dup(BpfProgramFD(findProgram(t, obj, "xdp_plain")))
	mustSucceed(t, "dup xdp_plain", err)
	t.Cleanup(func() { unix.Close(plain) })

	BpfObjectClose(obj)
	info, err := sys.ProgInfoByFD(plain)
	mustSucceed(t, "xdp_plain info", err)
	if !slices.Equal(info.MapIDs, want) {
		t.Errorf("xdp_plain map ids after the close %v, want the read-only data maps %v", info.MapIDs, want)
	}
}

// TestRodataNotBoundToClone checks that BpfProgramClone binds no map, as
// libbpf's clone leaves the bind to its caller: a clone of xdp_plain after
// the load lists no map, while the program the load loaded lists both
// read-only data maps.
func TestRodataNotBoundToClone(t *testing.T) {
	obj := openProg(t, mapCallsObject)
	loadOrSkip(t, obj)
	plain := findProgram(t, obj, "xdp_plain")
	clone, err := cloneUntilEnd(t, plain, nil)
	mustSucceed(t, "clone xdp_plain", err)

	info, err := sys.ProgInfoByFD(clone)
	mustSucceed(t, "clone info", err)
	if len(info.MapIDs) != 0 {
		t.Errorf("clone map ids %v, want none", info.MapIDs)
	}
	info, err = sys.ProgInfoByFD(BpfProgramFD(plain))
	mustSucceed(t, "xdp_plain info", err)
	if want := rodataMapIDs(t, obj); !slices.Equal(info.MapIDs, want) {
		t.Errorf("xdp_plain map ids %v, want the read-only data maps %v", info.MapIDs, want)
	}
}
