// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// tcpCAList lists the TCP congestion controls the kernel has registered.
const tcpCAList = "/proc/sys/net/ipv4/tcp_available_congestion_control"

// tcpCATrafficKernel, a KERNEL_VERSION value, is the first kernel the tests
// send a TCP connection through a registered BPF congestion control on. The
// 5.10 tier's kernel, Debian's 5.10.0-46-cloud-amd64 (5.10.262), oopses on
// an int3 in __x86_indirect_thunk_r15 when tcp_ack calls into it while the
// connection closes, and so does a C program that registers the same map
// with the pinned libbpf; registration alone works there.
const tcpCATrafficKernel = 5<<16 | 11<<8

// structOpsLoadedMap is a map after the load: whether the kernel has it,
// the value size, and the kernel's view of it, with the kernel value type
// of a struct_ops map by id and name.
type structOpsLoadedMap struct {
	Name                  string `json:"name"`
	Created               bool   `json:"created"`
	ValueSize             uint32 `json:"value_size"`
	InfoType              uint32 `json:"info_type"`
	InfoKeySize           uint32 `json:"info_key_size"`
	InfoValueSize         uint32 `json:"info_value_size"`
	InfoMaxEntries        uint32 `json:"info_max_entries"`
	InfoMapFlags          uint32 `json:"info_map_flags"`
	InfoBtfKeyTypeID      uint32 `json:"info_btf_key_type_id"`
	InfoBtfValueTypeID    uint32 `json:"info_btf_value_type_id"`
	BtfVmlinuxValueTypeID uint32 `json:"btf_vmlinux_value_type_id"`
	VmlinuxValueType      string `json:"vmlinux_value_type"`
}

// structOpsLoadedProgram is a program after the load: its settings and, when
// loaded, the kernel BTF object and type it attaches to, with the type's
// name and the name of the member its expected attach type selects.
type structOpsLoadedProgram struct {
	Name               string `json:"name"`
	Type               uint32 `json:"type"`
	ExpectedAttachType uint32 `json:"expected_attach_type"`
	Autoload           bool   `json:"autoload"`
	LoadStrategy       uint32 `json:"load_strategy"`
	Loaded             bool   `json:"loaded"`
	AttachBtfObjID     uint32 `json:"attach_btf_obj_id"`
	AttachBtfID        uint32 `json:"attach_btf_id"`
	AttachBtfType      string `json:"attach_btf_type"`
	AttachMember       string `json:"attach_member"`
}

// structOpsAttach is the attach of a struct_ops map: its errno, whether the
// link is a BPF link, the congestion control the map names and whether the
// kernel listed it while attached and after the destroy, and the kernel's
// value with its function pointer slots.
type structOpsAttach struct {
	Map                    string          `json:"map"`
	Errno                  int32           `json:"errno"`
	RealLink               bool            `json:"real_link"`
	CCName                 string          `json:"cc_name"`
	Registered             bool            `json:"registered"`
	Slots                  []structOpsSlot `json:"slots"`
	Value                  string          `json:"value"`
	DestroyErrno           int32           `json:"destroy_errno"`
	RegisteredAfterDestroy bool            `json:"registered_after_destroy"`
}

// structOpsSlot is a function pointer slot of the kernel's value: the
// program whose id or descriptor it holds, or its raw value.
type structOpsSlot struct {
	Member string `json:"member"`
	Prog   string `json:"prog"`
	As     string `json:"as"`
	Raw    uint64 `json:"raw"`
}

// requireTCPStructOps skips the test on a kernel without struct_ops for
// TCP congestion controls.
func requireTCPStructOps(t *testing.T) {
	t.Helper()

	kernel, err := vmlinuxBTF()
	if err != nil {
		t.Skipf("no kernel BTF: %v", err)
	}
	if kernel.Find(structOpsValuePrefix+"tcp_congestion_ops", btf.KindStruct) == nil {
		t.Skipf("kernel %s has no struct_ops for tcp_congestion_ops", kernelRelease(t))
	}
}

// requireStructOpsLink skips the test on a kernel without BPF_STRUCT_OPS
// links of struct_ops maps.
func requireStructOpsLink(t *testing.T) {
	t.Helper()

	if !kernelHasStructOpsLink(t) {
		t.Skipf("kernel %s has no struct_ops links", kernelRelease(t))
	}
}

// kernelHasStructOpsLink reports whether the kernel creates BPF_STRUCT_OPS
// links of struct_ops maps with BPF_F_LINK, which Linux 6.4 added with
// bpf_struct_ops_link_create. The link type itself is older, from 5.19,
// when the kernel used it only inside struct_ops maps.
func kernelHasStructOpsLink(t *testing.T) bool {
	t.Helper()

	return kernelFuncHas(t, "bpf_struct_ops_link_create")
}

// TestStructOpsLoadOracle loads every struct_ops fixture libbpf opens and
// compares the load with libbpf's: the errno, then the maps and programs
// after the load, then the attach of each struct_ops map, which registers
// its congestion control for a moment, and the kernel's value. The kernel's
// ids, offsets and sizes are compared on the kernel that produced the
// fixtures; elsewhere the types and members are compared by name.
func TestStructOpsLoadOracle(t *testing.T) {
	lockStructOps(t)
	for _, tc := range structOpsFixtures {
		want := loadStructOpsFixture(t, tc.fixture)
		if want.OpenErrno != 0 {
			continue
		}
		t.Run(tc.object, func(t *testing.T) {
			requireTCPStructOps(t)
			if tc.object == "struct_ops_link.bpf.o" && !kernelHasStructOpsLink(t) {
				// A kernel without struct_ops links refuses
				// BPF_F_LINK on the map, and libbpf's load on 5.10
				// fails with the same EINVAL.
				want.LoadErrno = int32(unix.EINVAL)
			}
			sameKernel := kernelRelease(t) == want.Kernel

			obj := openProg(t, tc.object)
			err := BpfObjectLoad(obj)
			if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
				t.Skipf("bpf() not permitted: %v", err)
			}
			if want.LoadErrno != 0 {
				if !errors.Is(err, unix.Errno(want.LoadErrno)) {
					t.Fatalf("load = %v, want errno %d", err, want.LoadErrno)
				}
				return
			}
			if err != nil {
				t.Fatalf("load: %v", err)
			}

			checkStructOpsLoadedMaps(t, obj, want.LoadedMaps, sameKernel)
			checkStructOpsLoadedPrograms(t, obj, want.LoadedPrograms, sameKernel)
			checkStructOpsAttaches(t, obj, want.Attach, sameKernel)
		})
	}
}

// checkStructOpsLoadedMaps compares the maps of a loaded obj with libbpf's.
func checkStructOpsLoadedMaps(t *testing.T, obj *BpfObject, want []structOpsLoadedMap, sameKernel bool) {
	t.Helper()

	var got []structOpsLoadedMap
	for m := BpfObjectNextMap(obj, nil); m != nil; m = BpfObjectNextMap(obj, m) {
		got = append(got, loadedStructOpsMap(t, m))
	}
	if !sameKernel {
		got, want = slices.Clone(got), slices.Clone(want)
		for _, maps := range [][]structOpsLoadedMap{got, want} {
			for i := range maps {
				if maps[i].BtfVmlinuxValueTypeID != 0 {
					maps[i].ValueSize, maps[i].InfoValueSize, maps[i].BtfVmlinuxValueTypeID = 0, 0, 0
				}
			}
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("maps after the load:\n got %+v\nwant %+v", got, want)
	}
}

// loadedStructOpsMap describes m after the load as the oracle does.
func loadedStructOpsMap(t *testing.T, m *BpfMap) structOpsLoadedMap {
	t.Helper()

	got := structOpsLoadedMap{Name: BpfMapName(m), ValueSize: BpfMapValueSize(m)}
	info, err := sys.MapInfoByFD(BpfMapFD(m))
	if err != nil {
		return got
	}
	got.Created = true
	got.InfoType, got.InfoKeySize, got.InfoValueSize = info.Type, info.KeySize, info.ValueSize
	got.InfoMaxEntries, got.InfoMapFlags = info.MaxEntries, info.MapFlags
	got.InfoBtfKeyTypeID, got.InfoBtfValueTypeID = info.BtfKeyTypeID, info.BtfValueTypeID
	got.BtfVmlinuxValueTypeID = info.BtfVmlinuxValueTypeID
	got.VmlinuxValueType = kernelTypeName(t, info.BtfVmlinuxValueTypeID)
	return got
}

// kernelTypeName returns the name of the vmlinux type id, or "" for 0.
func kernelTypeName(t *testing.T, id uint32) string {
	t.Helper()

	if id == 0 {
		return ""
	}
	typ, err := mustVmlinuxBTF(t).TypeByID(id)
	if err != nil {
		return ""
	}
	return typ.Name
}

// mustVmlinuxBTF returns the running kernel's BTF.
func mustVmlinuxBTF(t *testing.T) *btf.Spec {
	t.Helper()

	kernel, err := vmlinuxBTF()
	if err != nil {
		t.Fatalf("kernel BTF: %v", err)
	}
	return kernel
}

// checkStructOpsLoadedPrograms compares the programs of a loaded obj with
// libbpf's.
func checkStructOpsLoadedPrograms(t *testing.T, obj *BpfObject, want []structOpsLoadedProgram, sameKernel bool) {
	t.Helper()

	var got []structOpsLoadedProgram
	for p := BpfObjectNextProgram(obj, nil); p != nil; p = BpfObjectNextProgram(obj, p) {
		got = append(got, loadedStructOpsProgram(t, p))
	}
	// Older kernels, 5.10 among them, report no attach BTF type in the
	// program info, so neither would the oracle there.
	reportsAttach := kernelStructHasMember(t, "bpf_prog_info", "attach_btf_id")
	if !sameKernel {
		got, want = slices.Clone(got), slices.Clone(want)
		for _, progs := range [][]structOpsLoadedProgram{got, want} {
			for i := range progs {
				progs[i].ExpectedAttachType, progs[i].AttachBtfObjID, progs[i].AttachBtfID = 0, 0, 0
				if !reportsAttach {
					progs[i].AttachBtfType, progs[i].AttachMember = "", ""
				}
			}
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("programs after the load:\n got %+v\nwant %+v", got, want)
	}
}

// loadedStructOpsProgram describes p after the load as the oracle does.
func loadedStructOpsProgram(t *testing.T, p *BpfProgram) structOpsLoadedProgram {
	t.Helper()

	got := structOpsLoadedProgram{
		Name: BpfProgramName(p), Type: uint32(BpfProgramTypeOf(p)),
		ExpectedAttachType: uint32(BpfProgramExpectedAttachType(p)), Autoload: BpfProgramAutoload(p),
		LoadStrategy: uint32(BpfProgramLoadStrategy(p)),
	}
	if BpfProgramFD(p) < 0 {
		return got
	}
	info, err := sys.ProgInfoByFD(BpfProgramFD(p))
	if err != nil {
		t.Fatalf("%s info: %v", p.name, err)
	}
	got.Loaded = true
	got.AttachBtfObjID, got.AttachBtfID = info.AttachBtfObjID, info.AttachBtfID
	got.AttachBtfType = kernelTypeName(t, info.AttachBtfID)
	if typ, err := mustVmlinuxBTF(t).TypeByID(info.AttachBtfID); err == nil && int(got.ExpectedAttachType) < len(typ.Members) {
		got.AttachMember = typ.Members[got.ExpectedAttachType].Name
	}
	return got
}

// checkStructOpsAttaches attaches every struct_ops map of obj in turn and
// compares each attach with libbpf's.
func checkStructOpsAttaches(t *testing.T, obj *BpfObject, want []structOpsAttach, sameKernel bool) {
	t.Helper()

	var got []structOpsAttach
	for m := BpfObjectNextMap(obj, nil); m != nil; m = BpfObjectNextMap(obj, m) {
		if bpfMapIsStructOps(m) {
			got = append(got, attachStructOps(t, obj, m))
		}
	}
	if len(got) != len(want) {
		t.Fatalf("%d attaches, libbpf %d", len(got), len(want))
	}
	for i := range want {
		g, w := got[i], want[i]
		if !sameKernel {
			// Kernels declare the struct's members in different
			// orders, and the value follows the kernel's layout.
			g.Value, w.Value = "", ""
			g.Slots, w.Slots = sortedSlots(g.Slots), sortedSlots(w.Slots)
		}
		if !reflect.DeepEqual(g, w) {
			t.Errorf("attach:\n got %+v\nwant %+v", g, w)
		}
	}
}

// sortedSlots returns a copy of slots sorted by member name.
func sortedSlots(slots []structOpsSlot) []structOpsSlot {
	return slices.SortedFunc(slices.Values(slots), func(a, b structOpsSlot) int {
		return strings.Compare(a.Member, b.Member)
	})
}

// attachStructOps attaches m, records what the oracle does and destroys
// the link.
func attachStructOps(t *testing.T, obj *BpfObject, m *BpfMap) structOpsAttach {
	t.Helper()

	got := structOpsAttach{Map: BpfMapName(m)}
	name, hasName := structOpsCCName(t, obj, m)
	if hasName {
		requireCCUnregistered(t, name)
	}
	link, err := BpfMapAttachStructOps(m)
	if err != nil {
		var e *Error
		if !errors.As(err, &e) {
			t.Fatalf("attach %s: %v", got.Map, err)
		}
		got.Errno = int32(e.Errno)
		if errors.Is(err, enotsupp) {
			t.Skipf("kernel cannot attach struct_ops programs, no BPF trampoline or text poke as on arm64 before 6.0: %v", err)
		}
		return got
	}
	t.Cleanup(func() { BpfLinkDestroy(link) })

	got.RealLink = BpfLinkFD(link) != BpfMapFD(m)
	if hasName {
		got.CCName, got.Registered = name, ccRegistered(t, name)
	}
	got.Slots, got.Value = kernelStructOpsValue(t, obj, m)
	if err := BpfLinkDetach(link); err != nil {
		got.DestroyErrno = int32(errnoFromError(err))
	}
	BpfLinkDestroy(link)
	if hasName {
		got.RegisteredAfterDestroy = ccRegistered(t, name)
	}
	return got
}

// structOpsCCName returns the name member of the local value of m, cut at
// its first NUL, and whether the local struct has one.
func structOpsCCName(t *testing.T, obj *BpfObject, m *BpfMap) (string, bool) {
	t.Helper()

	typ, err := obj.btf.TypeByID(m.stOps.typeID)
	if err != nil {
		t.Fatalf("map %s: %v", m.name, err)
	}
	idx := findMemberByName(typ, "name")
	if idx < 0 {
		return "", false
	}
	off := typ.Members[idx].Offset / 8
	name, _, _ := bytes.Cut(BpfMapInitialValue(m)[off:off+16], []byte{0})
	return string(name), true
}

// ccRegistered reports whether the kernel lists the congestion control.
func ccRegistered(t *testing.T, name string) bool {
	t.Helper()

	data, err := os.ReadFile(tcpCAList)
	if err != nil {
		t.Fatalf("read %s: %v", tcpCAList, err)
	}
	return slices.Contains(strings.Fields(string(data)), name)
}

// requireCCUnregistered fails the test when the congestion control is
// already registered, by a run that did not unregister it: a struct_ops
// map registered without a link outlives its process.
func requireCCUnregistered(t *testing.T, name string) {
	t.Helper()

	if ccRegistered(t, name) {
		t.Fatalf("congestion control %s is already registered; remove it with bpftool struct_ops unregister name %s", name, name)
	}
}

// kernelStructOpsValue reads the value the kernel holds for the registered
// struct_ops map m and returns its function pointer slots and its hex with
// the header before the kernel struct and those slots zeroed, as the
// oracle does.
func kernelStructOpsValue(t *testing.T, obj *BpfObject, m *BpfMap) ([]structOpsSlot, string) {
	t.Helper()

	kernel := mustVmlinuxBTF(t)
	local, err := obj.btf.TypeByID(m.stOps.typeID)
	if err != nil {
		t.Fatalf("map %s: %v", m.name, err)
	}
	kernID := findByNameKind(kernel, 1, local.Name[:bpfCoreEssentialNameLen(local.Name)], btf.KindStruct)
	vtype, err := kernel.TypeByID(m.btfVmlinuxValueTypeID)
	if err != nil || kernID == 0 {
		t.Fatalf("map %s: kernel types %d and %d: %v", m.name, kernID, m.btfVmlinuxValueTypeID, err)
	}
	dataOff := -1
	for _, member := range vtype.Members {
		if member.Type == kernID {
			dataOff = int(member.Offset / 8)
		}
	}

	value := make([]byte, BpfMapValueSize(m))
	if err := BpfMapLookupElem(m, make([]byte, 4), value, 0); err != nil || dataOff < 0 {
		t.Fatalf("map %s: lookup the value: %v", m.name, err)
	}
	clear(value[:dataOff])
	kern, _ := kernel.TypeByID(kernID)
	slots := []structOpsSlot{}
	for _, member := range kern.Members {
		if !resolveFuncPtr(kernel, member.Type) {
			continue
		}
		off := dataOff + int(member.Offset/8)
		slot := binary.NativeEndian.Uint64(value[off:])
		clear(value[off : off+8])
		if slot != 0 {
			slots = append(slots, structOpsSlotOf(obj, member.Name, slot))
		}
	}
	return slots, hex.EncodeToString(value)
}

// structOpsSlotOf names the program whose id or descriptor value is.
func structOpsSlotOf(obj *BpfObject, member string, value uint64) structOpsSlot {
	for _, p := range obj.programs {
		if p.fd >= 0 && uint64(progIDOf(p.fd)) == value {
			return structOpsSlot{Member: member, Prog: p.name, As: "id"}
		}
		if p.fd >= 0 && uint64(p.fd) == value {
			return structOpsSlot{Member: member, Prog: p.name, As: "fd"}
		}
	}
	return structOpsSlot{Member: member, Raw: value}
}

// TestStructOpsRegisterTCP registers the fixtures' TCP congestion control,
// through the map value and through a BPF_STRUCT_OPS link, and uses it: the
// kernel lists it, a loopback connection set to it reports it and runs its
// init callback, and after the destroy the kernel no longer lists it. The
// connection is left out before tcpCATrafficKernel.
func TestStructOpsRegisterTCP(t *testing.T) {
	lockStructOps(t)
	for _, tc := range []struct {
		object, cc string
		link       bool
	}{
		{"struct_ops.bpf.o", "gobpfgo_cc", false},
		{"struct_ops_link.bpf.o", "gobpfgo_cc_link", true},
	} {
		t.Run(tc.cc, func(t *testing.T) {
			requireTCPStructOps(t)
			if tc.link {
				requireStructOpsLink(t)
			}
			obj := loadTestObject(t, progsDir+"/"+tc.object)
			defer BpfObjectClose(obj)
			m := BpfObjectFindMapByName(obj, tc.cc)
			requireCCUnregistered(t, tc.cc)

			link, err := BpfMapAttachStructOps(m)
			if err != nil {
				if errors.Is(err, enotsupp) {
					t.Skipf("kernel cannot attach struct_ops programs, no BPF trampoline or text poke as on arm64 before 6.0: %v", err)
				}
				t.Fatalf("BpfMapAttachStructOps: %v", err)
			}
			defer BpfLinkDestroy(link)
			checkStructOpsLink(t, link, m, tc.link)
			if !ccRegistered(t, tc.cc) {
				t.Fatalf("%s is not registered", tc.cc)
			}

			if getKernelVersion() >= tcpCATrafficKernel {
				connectWithCC(t, tc.cc)
				if calls := mapValue(t, obj, ".bss"); calls < 1 {
					t.Errorf("init_calls = %d, want at least 1", calls)
				}
			} else {
				t.Logf("kernel %s: no connection through %s, which oopses this kernel", kernelRelease(t), tc.cc)
			}

			if err := BpfLinkDetach(link); err != nil {
				t.Fatalf("BpfLinkDetach: %v", err)
			}
			if ccRegistered(t, tc.cc) {
				t.Errorf("%s is still registered after the detach", tc.cc)
			}
			if fd := BpfLinkFD(link); fd != -1 {
				t.Errorf("after the detach the link descriptor is %d, want -1", fd)
			}
			// The detach must leave the map's descriptor, which the
			// object owns, open.
			if _, err := sys.MapInfoByFD(BpfMapFD(m)); err != nil {
				t.Errorf("map descriptor %d after the detach: %v", BpfMapFD(m), err)
			}
		})
	}
}

// checkStructOpsLink checks the link of the struct_ops map m: a
// BPF_STRUCT_OPS link of the map when withLink is set, the map's own
// descriptor otherwise.
func checkStructOpsLink(t *testing.T, link *BpfLink, m *BpfMap, withLink bool) {
	t.Helper()

	if !withLink {
		if BpfLinkFD(link) != BpfMapFD(m) {
			t.Errorf("link descriptor %d, want the map's %d", BpfLinkFD(link), BpfMapFD(m))
		}
		return
	}
	info := fdinfo(t, BpfLinkFD(link))
	if info["link_type"] != "struct_ops" {
		t.Errorf("link fdinfo %v, want link_type struct_ops", info)
	}
	mapInfo, err := sys.MapInfoByFD(BpfMapFD(m))
	if err != nil {
		t.Fatalf("map info: %v", err)
	}
	if id := info["map_id"]; id != strconv.FormatUint(uint64(mapInfo.ID), 10) {
		t.Errorf("link map_id %q, want %d", id, mapInfo.ID)
	}
}

// connectWithCC opens a loopback TCP connection whose client side uses the
// congestion control cc and checks that the socket reports it.
func connectWithCC(t *testing.T, cc string) {
	t.Helper()

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("socket: %v", err)
	}
	defer unix.Close(fd)
	if err := unix.SetsockoptString(fd, unix.IPPROTO_TCP, unix.TCP_CONGESTION, cc); err != nil {
		t.Fatalf("set TCP_CONGESTION %s: %v", cc, err)
	}
	addr := &unix.SockaddrInet4{Port: ln.Addr().(*net.TCPAddr).Port, Addr: [4]byte{127, 0, 0, 1}}
	if err := unix.Connect(fd, addr); err != nil {
		t.Fatalf("connect: %v", err)
	}
	conn, err := ln.Accept()
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	defer conn.Close()

	got, err := unix.GetsockoptString(fd, unix.IPPROTO_TCP, unix.TCP_CONGESTION)
	if err != nil || strings.TrimRight(got, "\x00") != cc {
		t.Errorf("TCP_CONGESTION = %q, %v, want %s", got, err, cc)
	}
}
