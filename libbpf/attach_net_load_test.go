// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// The root tests in this file attach tcx.bpf.o to the loopback interface,
// netfilter.bpf.o to the IPv4 LOCAL_OUT hook and netkit.bpf.o to a netkit
// pair they create with iproute2. They check the link through its fdinfo,
// run the program on a UDP datagram where it counts one, and destroy the
// link. The refusals check that the kernel reads each option where the port
// writes it: a field at the wrong offset would not produce the kernel's
// errno for it. They skip when bpf() is not permitted, and skip with the
// kernel's errno when the kernel BTF shows it lacks the attach type.

// The datagram the tcx and netfilter programs count: tcx.bpf.o matches its
// UDP destination port and netfilter.bpf.o the IPv4 length of its 77-byte
// payload with the 20-byte IPv4 and 8-byte UDP headers.
const (
	netTestPort       = 4242
	netTestPayloadLen = 77
)

// TestBpfProgramAttachTcx attaches each program of tcx.bpf.o to the
// loopback interface with nil and zero options, checks the tcx link, its
// ifindex and attach type, and requires one run for one datagram, which
// crosses loopback egress and ingress once each, and none after destroy.
func TestBpfProgramAttachTcx(t *testing.T) {
	obj := loadTestObject(t, progsDir+"/tcx.bpf.o")
	defer BpfObjectClose(obj)
	lo := loopbackIndex(t)

	directions := map[string]string{"tcx_ingress": "ingress", "tcx_egress": "egress"}
	for name, direction := range directions {
		prog := findProgram(t, obj, name)
		for how, opts := range map[string]*BpfTcxOpts{"nil options": nil, "zero options": {}} {
			t.Run(name+"/"+how, func(t *testing.T) {
				link, err := BpfProgramAttachTcx(prog, lo, opts)
				if err != nil {
					skipIfNotPermitted(t, err)
					skipIfKernelLacksAttachType(t, "BPF_TCX_INGRESS", err)
					t.Fatalf("attach: %v", err)
				}
				checkLinkFdinfo(t, link, prog, "tcx", map[string]string{
					"ifindex":     strconv.Itoa(lo),
					"attach_type": fdinfoAttachType(prog, direction),
				})
				checkDatagramRuns(t, obj, link, 1)
			})
		}
	}
}

// TestBpfProgramAttachTcxPlacement places a second tcx_ingress before the
// link of a first one on loopback ingress, by link id, and after it, by link
// descriptor, and checks that the kernel reads the relative id, the
// relative descriptor and the expected revision: a missing link id returns
// ENOENT and a stale revision ESTALE. The two programs come from two loads
// of tcx.bpf.o, because the kernel refuses a program twice in one chain.
func TestBpfProgramAttachTcxPlacement(t *testing.T) {
	anchorObj := loadTestObject(t, progsDir+"/tcx.bpf.o")
	defer BpfObjectClose(anchorObj)
	obj := loadTestObject(t, progsDir+"/tcx.bpf.o")
	defer BpfObjectClose(obj)
	lo := loopbackIndex(t)
	anchor := findProgram(t, anchorObj, "tcx_ingress")
	prog := findProgram(t, obj, "tcx_ingress")

	anchorLink, err := BpfProgramAttachTcx(anchor, lo, nil)
	if err != nil {
		skipIfNotPermitted(t, err)
		skipIfKernelLacksAttachType(t, "BPF_TCX_INGRESS", err)
		t.Fatalf("attach anchor: %v", err)
	}
	defer destroyLink(t, anchorLink)

	placements := map[string]BpfTcxOpts{
		"before link id": {Flags: BPF_F_BEFORE | BPF_F_LINK, RelativeID: linkID(t, anchorLink)},
		"after link fd":  {Flags: BPF_F_AFTER | BPF_F_LINK, RelativeFD: uint32(BpfLinkFD(anchorLink))},
	}
	for name, opts := range placements {
		t.Run(name, func(t *testing.T) {
			link, err := BpfProgramAttachTcx(prog, lo, &opts)
			if err != nil {
				t.Fatalf("attach: %v", err)
			}
			checkLinkFdinfo(t, link, prog, "tcx", map[string]string{"ifindex": strconv.Itoa(lo)})
			destroyLink(t, link)
		})
	}

	refused := map[string]struct {
		opts  BpfTcxOpts
		errno unix.Errno
	}{
		"missing link id": {BpfTcxOpts{Flags: BPF_F_BEFORE | BPF_F_LINK, RelativeID: math.MaxUint32}, unix.ENOENT},
		"stale revision":  {BpfTcxOpts{ExpectedRevision: math.MaxUint64}, unix.ESTALE},
	}
	for name, c := range refused {
		t.Run(name, func(t *testing.T) {
			link, err := BpfProgramAttachTcx(prog, lo, &c.opts)
			checkAttachError(t, link, err, "bpf_program__attach_tcx", c.errno)
		})
	}
}

// TestBpfProgramAttachNetfilter attaches nf_local_out to the IPv4 LOCAL_OUT
// hook, checks the netfilter link and its hook, and requires the program to
// count the datagram and to stop after destroy. Other host traffic of the
// datagram's length may add runs, so the count must grow, not be exact.
func TestBpfProgramAttachNetfilter(t *testing.T) {
	skipIfKernelLacksProgType(t, "BPF_PROG_TYPE_NETFILTER")
	obj := loadTestObject(t, progsDir+"/netfilter.bpf.o")
	defer BpfObjectClose(obj)
	prog := findProgram(t, obj, "nf_local_out")

	opts := &BpfNetfilterOpts{Pf: unix.NFPROTO_IPV4, Hooknum: unix.NF_INET_LOCAL_OUT, Priority: -128}
	link, err := BpfProgramAttachNetfilter(prog, opts)
	if err != nil {
		skipIfNotPermitted(t, err)
		skipIfKernelLacksAttachType(t, "BPF_NETFILTER", err)
		t.Fatalf("attach: %v", err)
	}
	// The kernel prints the hook on one line, so the "pf" key holds the
	// rest of it.
	checkLinkFdinfo(t, link, prog, "netfilter", map[string]string{
		"pf": fmt.Sprintf("%d\thooknum:\t%d\tprio:\t%d", opts.Pf, opts.Hooknum, opts.Priority),
	})
	checkDatagramRuns(t, obj, link, -1)
}

// TestBpfProgramAttachNetfilterRefused checks the kernel's errno for each
// netfilter option it refuses, which proves the field reaches the kernel at
// its offset: no protocol family, as nil options give, is EAFNOSUPPORT, a
// hook number past the last hook EPROTO, an unknown flag EOPNOTSUPP, and
// the reserved first priority, or a priority before defragmentation with
// BPF_F_NETFILTER_IP_DEFRAG, ERANGE.
func TestBpfProgramAttachNetfilterRefused(t *testing.T) {
	skipIfKernelLacksProgType(t, "BPF_PROG_TYPE_NETFILTER")
	obj := loadTestObject(t, progsDir+"/netfilter.bpf.o")
	defer BpfObjectClose(obj)
	prog := findProgram(t, obj, "nf_local_out")
	skipIfKernelLacksAttachType(t, "BPF_NETFILTER", nil)

	ipv4 := func(o BpfNetfilterOpts) *BpfNetfilterOpts {
		o.Pf, o.Hooknum = unix.NFPROTO_IPV4, unix.NF_INET_LOCAL_OUT
		return &o
	}
	tests := []struct {
		name  string
		opts  *BpfNetfilterOpts
		errno unix.Errno
	}{
		{"nil options", nil, unix.EAFNOSUPPORT},
		{"hook number", &BpfNetfilterOpts{Pf: unix.NFPROTO_IPV4, Hooknum: unix.NF_INET_NUMHOOKS}, unix.EPROTO},
		{"unknown flag", ipv4(BpfNetfilterOpts{Flags: BPF_F_NETFILTER_IP_DEFRAG << 1}), unix.EOPNOTSUPP},
		{"first priority", ipv4(BpfNetfilterOpts{Priority: math.MinInt32}), unix.ERANGE},
		{"defrag priority", ipv4(BpfNetfilterOpts{Priority: -500, Flags: BPF_F_NETFILTER_IP_DEFRAG}), unix.ERANGE},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			link, err := BpfProgramAttachNetfilter(prog, tt.opts)
			skipIfNotPermitted(t, err)
			checkAttachError(t, link, err, "bpf_program__attach_netfilter", tt.errno)
		})
	}
}

// TestBpfProgramAttachNetkit creates a netkit pair, attaches netkit_primary
// and netkit_peer through the primary's ifindex with nil and zero options,
// and checks each netkit link: the kernel attaches the peer program to the
// peer device, whose ifindex the link reports. A second primary program
// attaches before the first by link id; a stale revision returns ESTALE, a
// missing relative link id ENOENT, and an interface that is not a netkit
// device ENXIO.
func TestBpfProgramAttachNetkit(t *testing.T) {
	obj := loadTestObject(t, progsDir+"/netkit.bpf.o")
	defer BpfObjectClose(obj)
	skipIfKernelLacksAttachType(t, "BPF_NETKIT_PRIMARY", nil)
	primary, peer := createNetkitPair(t)

	targets := map[string]struct {
		ifindex   int
		direction string
	}{
		"netkit_primary": {primary, "primary"},
		"netkit_peer":    {peer, "peer"},
	}
	for name, target := range targets {
		prog := findProgram(t, obj, name)
		for how, opts := range map[string]*BpfNetkitOpts{"nil options": nil, "zero options": {}} {
			t.Run(name+"/"+how, func(t *testing.T) {
				link, err := BpfProgramAttachNetkit(prog, primary, opts)
				if err != nil {
					skipIfNotPermitted(t, err)
					t.Fatalf("attach: %v", err)
				}
				checkLinkFdinfo(t, link, prog, "netkit", map[string]string{
					"ifindex":     strconv.Itoa(target.ifindex),
					"attach_type": fdinfoAttachType(prog, target.direction),
				})
				destroyLink(t, link)
			})
		}
	}

	prog := findProgram(t, obj, "netkit_primary")
	t.Run("before link id", func(t *testing.T) {
		checkNetkitPlacement(t, prog, primary)
	})

	refused := []struct {
		name    string
		ifindex int
		opts    *BpfNetkitOpts
		errno   unix.Errno
	}{
		{"stale revision", primary, &BpfNetkitOpts{ExpectedRevision: math.MaxUint64}, unix.ESTALE},
		{"missing link id", primary, &BpfNetkitOpts{Flags: BPF_F_BEFORE | BPF_F_LINK, RelativeID: math.MaxUint32}, unix.ENOENT},
		{"loopback", loopbackIndex(t), nil, unix.ENXIO},
	}
	for _, tt := range refused {
		t.Run(tt.name, func(t *testing.T) {
			link, err := BpfProgramAttachNetkit(prog, tt.ifindex, tt.opts)
			checkAttachError(t, link, err, "bpf_program__attach_netkit", tt.errno)
		})
	}
}

// checkNetkitPlacement attaches anchor to the netkit primary device, then
// the netkit_primary program of a second load of netkit.bpf.o before it by
// link id, which the kernel finds only when it reads the id where the port
// writes it: an id of 0 is ENOENT.
func checkNetkitPlacement(t *testing.T, anchor *BpfProgram, primary int) {
	t.Helper()

	obj := loadTestObject(t, progsDir+"/netkit.bpf.o")
	defer BpfObjectClose(obj)
	prog := findProgram(t, obj, "netkit_primary")

	anchorLink, err := BpfProgramAttachNetkit(anchor, primary, nil)
	if err != nil {
		t.Fatalf("attach anchor: %v", err)
	}
	defer destroyLink(t, anchorLink)

	link, err := BpfProgramAttachNetkit(prog, primary, &BpfNetkitOpts{
		Flags:      BPF_F_BEFORE | BPF_F_LINK,
		RelativeID: linkID(t, anchorLink),
	})
	if err != nil {
		t.Fatalf("attach before link id %d: %v", linkID(t, anchorLink), err)
	}
	checkLinkFdinfo(t, link, prog, "netkit", map[string]string{"ifindex": strconv.Itoa(primary)})
	destroyLink(t, link)
}

// TestBpfProgramAttachNetOtherSection attaches programs loaded for another
// section and checks that the attach keeps the program's attach type, as
// libbpf does: the kernel refuses a netkit program on the loopback tcx hook
// with ENXIO, because the netkit attach type needs a netkit device, a
// netfilter program through the tcx attach with EAFNOSUPPORT, because it
// becomes a netfilter link without a protocol family, and a tcx program
// through the netfilter attach with EINVAL. A tcx program through the netkit
// attach on loopback creates a tcx link.
func TestBpfProgramAttachNetOtherSection(t *testing.T) {
	skipIfKernelLacksAttachType(t, "BPF_NETKIT_PRIMARY", nil)
	skipIfKernelLacksProgType(t, "BPF_PROG_TYPE_NETFILTER")
	tcx := loadTestObject(t, progsDir+"/tcx.bpf.o")
	defer BpfObjectClose(tcx)
	netkit := loadTestObject(t, progsDir+"/netkit.bpf.o")
	defer BpfObjectClose(netkit)
	netfilter := loadTestObject(t, progsDir+"/netfilter.bpf.o")
	defer BpfObjectClose(netfilter)
	skipIfKernelLacksAttachType(t, "BPF_NETKIT_PRIMARY", nil)
	lo := loopbackIndex(t)
	tcxProg := findProgram(t, tcx, "tcx_ingress")

	refused := []struct {
		name  string
		op    string
		errno unix.Errno
		call  func() (*BpfLink, error)
	}{
		{"netkit program as tcx", "bpf_program__attach_tcx", unix.ENXIO, func() (*BpfLink, error) {
			return BpfProgramAttachTcx(findProgram(t, netkit, "netkit_primary"), lo, nil)
		}},
		{"netfilter program as tcx", "bpf_program__attach_tcx", unix.EAFNOSUPPORT, func() (*BpfLink, error) {
			return BpfProgramAttachTcx(findProgram(t, netfilter, "nf_local_out"), lo, nil)
		}},
		{"tcx program as netfilter", "bpf_program__attach_netfilter", unix.EINVAL, func() (*BpfLink, error) {
			return BpfProgramAttachNetfilter(tcxProg, &BpfNetfilterOpts{Pf: unix.NFPROTO_IPV4, Hooknum: unix.NF_INET_LOCAL_OUT})
		}},
	}
	for _, tt := range refused {
		t.Run(tt.name, func(t *testing.T) {
			link, err := tt.call()
			skipIfNotPermitted(t, err)
			checkAttachError(t, link, err, tt.op, tt.errno)
		})
	}

	t.Run("tcx program as netkit", func(t *testing.T) {
		link, err := BpfProgramAttachNetkit(tcxProg, lo, nil)
		if err != nil {
			t.Fatalf("attach: %v", err)
		}
		checkLinkFdinfo(t, link, tcxProg, "tcx", map[string]string{"ifindex": strconv.Itoa(lo)})
		destroyLink(t, link)
	})
}

// TestBpfProgramAttachNetSections checks that the automatic attach of the
// loaded tcx, netkit and netfilter programs returns EOPNOTSUPP, as libbpf's
// bpf_program__attach does for sections without an attach function, and
// that the explicit attaches refuse the programs once their object is
// closed.
func TestBpfProgramAttachNetSections(t *testing.T) {
	skipIfKernelLacksAttachType(t, "BPF_NETKIT_PRIMARY", nil)
	skipIfKernelLacksProgType(t, "BPF_PROG_TYPE_NETFILTER")
	objects := map[string][]string{
		"tcx.bpf.o":       {"tcx_ingress", "tcx_egress"},
		"netkit.bpf.o":    {"netkit_primary", "netkit_peer"},
		"netfilter.bpf.o": {"nf_local_out"},
	}
	for object, names := range objects {
		obj := loadTestObject(t, progsDir+"/"+object)
		var progs []*BpfProgram
		for _, name := range names {
			prog := findProgram(t, obj, name)
			progs = append(progs, prog)
			link, err := BpfProgramAttach(prog)
			checkAttachError(t, link, err, "bpf_program__attach", unix.EOPNOTSUPP)
		}
		BpfObjectClose(obj)

		for _, prog := range progs {
			for _, c := range attachFDCalls() {
				link, err := c.attach(prog)
				checkAttachError(t, link, err, c.op, unix.EINVAL)
			}
		}
	}
}

// checkDatagramRuns sends one datagram to the loopback address and requires
// the counts map of obj to grow by want runs, or by at least one when want
// is negative, then destroys link and requires another datagram to add no
// run.
func checkDatagramRuns(t *testing.T, obj *BpfObject, link *BpfLink, want int64) {
	t.Helper()

	before := mapValue(t, obj, "counts")
	sendLoopbackDatagram(t)
	got := int64(mapValue(t, obj, "counts") - before)
	if want >= 0 && got != want || want < 0 && got < 1 {
		t.Errorf("one datagram counted %d runs, want %s", got, runsWanted(want))
	}

	destroyLink(t, link)
	before = mapValue(t, obj, "counts")
	sendLoopbackDatagram(t)
	if after := mapValue(t, obj, "counts"); after != before {
		t.Errorf("a datagram after destroy counted %d runs, want 0", after-before)
	}
}

func runsWanted(want int64) string {
	if want < 0 {
		return "at least 1"
	}
	return strconv.FormatInt(want, 10)
}

// sendLoopbackDatagram sends one UDP datagram with a netTestPayloadLen-byte
// payload to 127.0.0.1:netTestPort. Nothing needs to listen: the datagram
// passes the loopback hooks and LOCAL_OUT before the port is looked up.
func sendLoopbackDatagram(t *testing.T) {
	t.Helper()

	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: netTestPort})
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write(make([]byte, netTestPayloadLen)); err != nil {
		t.Fatalf("send datagram: %v", err)
	}
}

// loopbackIndex returns the ifindex of the loopback interface.
func loopbackIndex(t *testing.T) int {
	t.Helper()

	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatalf("loopback interface: %v", err)
	}
	return lo.Index
}

// fdinfoAttachType returns the attach_type value a tcx or netkit link's
// fdinfo prints for prog: the number and the hook direction in parentheses.
func fdinfoAttachType(prog *BpfProgram, direction string) string {
	return fmt.Sprintf("%d (%s)", prog.expectedAttachType, direction)
}

// skipIfKernelLacksAttachType skips the test, with err when it is not nil,
// when the running kernel's enum bpf_attach_type has no value name.
func skipIfKernelLacksAttachType(t *testing.T, name string, err error) {
	t.Helper()

	if kernelEnumHas(t, "bpf_attach_type", name) {
		return
	}
	if err != nil {
		t.Skipf("kernel lacks %s: %v", name, err)
	}
	t.Skipf("kernel lacks %s", name)
}

// skipIfKernelLacksProgType skips when the running kernel's BTF lacks a
// program type, before a fixture that needs the type is loaded. A kernel
// that does not know the type refuses the load with EINVAL.
func skipIfKernelLacksProgType(t *testing.T, name string) {
	t.Helper()

	if !kernelEnumHas(t, "bpf_prog_type", name) {
		t.Skipf("kernel lacks %s", name)
	}
}

// createNetkitPair creates a netkit pair in the test's network namespace
// with iproute2, removes it when the test ends, and returns the primary and
// peer ifindex. It skips the test when the ip tool is missing, when its
// link help does not list the netkit type, or when the kernel refuses to
// create the pair, with the tool's output.
func createNetkitPair(t *testing.T) (primary, peer int) {
	t.Helper()

	ip, err := exec.LookPath("ip")
	if err != nil {
		t.Skipf("netkit pair: iproute2 ip not found: %v", err)
	}
	help, _ := exec.Command(ip, "link", "help").CombinedOutput()
	if !strings.Contains(string(help), "netkit") {
		t.Skipf("netkit pair: %s link help lists no netkit type", ip)
	}

	primaryName := fmt.Sprintf("gnkp%d", os.Getpid())
	peerName := fmt.Sprintf("gnkq%d", os.Getpid())
	out, err := exec.Command(ip, "link", "add", primaryName, "type", "netkit", "peer", "name", peerName).CombinedOutput()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			t.Skipf("netkit pair: %s link add refused: %s", ip, strings.TrimSpace(string(out)))
		}
		t.Fatalf("netkit pair: run %s: %v", ip, err)
	}
	t.Cleanup(func() {
		if out, err := exec.Command(ip, "link", "del", primaryName).CombinedOutput(); err != nil {
			t.Errorf("delete netkit pair: %v: %s", err, out)
		}
	})
	return interfaceIndex(t, primaryName), interfaceIndex(t, peerName)
}

func interfaceIndex(t *testing.T, name string) int {
	t.Helper()

	iface, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatalf("interface %s: %v", name, err)
	}
	return iface.Index
}

// attachNetfilterHook is the netfilter hook of a netfilter case in the
// attach fixture. A Pf of 0 stands for nil options, which libbpf reads as
// all zeros.
type attachNetfilterHook struct {
	Pf       uint32 `json:"pf"`
	Hooknum  uint32 `json:"hooknum"`
	Priority int32  `json:"priority"`
}

// attachLinkInfo is the link libbpf created for a tcx, netkit or netfilter
// case of the attach fixture, from bpf_link_get_info_by_fd: the link type
// name, the interface and attach type of a tcx or netkit link, and the hook
// of a netfilter link.
type attachLinkInfo struct {
	Type       string `json:"type"`
	Ifindex    uint32 `json:"ifindex"`
	AttachType uint32 `json:"attach_type"`
	Pf         uint32 `json:"pf"`
	Hooknum    uint32 `json:"hooknum"`
	Priority   int32  `json:"priority"`
	Flags      uint32 `json:"flags"`
}

// attachNetCase attaches a tcx, netkit or netfilter case as the oracle does:
// to the interface the target names, or ifindex 0 for an empty target, with
// nil options, or to the case's netfilter hook, with nil options when its
// protocol family is 0.
func attachNetCase(t *testing.T, prog *BpfProgram, c attachCase) (*BpfLink, error) {
	t.Helper()

	if c.Kind == "netfilter" {
		var opts *BpfNetfilterOpts
		if c.Netfilter != nil && c.Netfilter.Pf != 0 {
			opts = &BpfNetfilterOpts{Pf: c.Netfilter.Pf, Hooknum: c.Netfilter.Hooknum, Priority: c.Netfilter.Priority}
		}
		return BpfProgramAttachNetfilter(prog, opts)
	}

	ifindex := 0
	if c.Target != "" {
		ifindex = interfaceIndex(t, c.Target)
	}
	if c.Kind == "tcx" {
		return BpfProgramAttachTcx(prog, ifindex, nil)
	}
	return BpfProgramAttachNetkit(prog, ifindex, nil)
}

// netCaseAttachTypes names, for a tcx, netkit or netfilter case's kind or
// object, the attach type the running kernel must know for the case to run.
var netCaseAttachTypes = map[string]string{
	"tcx":             "BPF_TCX_INGRESS",
	"tcx.bpf.o":       "BPF_TCX_INGRESS",
	"netkit":          "BPF_NETKIT_PRIMARY",
	"netkit.bpf.o":    "BPF_NETKIT_PRIMARY",
	"netfilter":       "BPF_NETFILTER",
	"netfilter.bpf.o": "BPF_NETFILTER",
}

// netCaseSkip returns why the running kernel cannot run the tcx, netkit or
// netfilter case c, or "" when it can: its kernel BTF must have the attach
// types of the case's kind and of its object's programs.
func netCaseSkip(t *testing.T, c attachCase) string {
	for _, key := range []string{c.Kind, c.Object} {
		name, ok := netCaseAttachTypes[key]
		if !ok {
			t.Fatalf("net case %s with %s: no attach type known for %q", c.Kind, c.Object, key)
		}
		if !kernelEnumHas(t, "bpf_attach_type", name) {
			return "kernel lacks " + name
		}
	}
	return ""
}

// checkAttachCaseLink requires link, which the port created for a tcx,
// netkit or netfilter case, to match the link libbpf created: the link type,
// and the ifindex and attach type of a tcx or netkit link or the hook of a
// netfilter link, read from the kernel's fdinfo. The fdinfo of a netfilter
// link does not print its flags, which the case leaves 0.
func checkAttachCaseLink(t *testing.T, want *attachLinkInfo, link *BpfLink, prog *BpfProgram) {
	t.Helper()

	switch want.Type {
	case "tcx", "netkit":
		checkLinkFdinfo(t, link, prog, want.Type, map[string]string{"ifindex": strconv.FormatUint(uint64(want.Ifindex), 10)})
		value := fdinfo(t, BpfLinkFD(link))["attach_type"]
		if number, _, _ := strings.Cut(value, " "); number != strconv.FormatUint(uint64(want.AttachType), 10) {
			t.Errorf("attach_type = %q, want %d", value, want.AttachType)
		}
	case "netfilter":
		checkLinkFdinfo(t, link, prog, want.Type, map[string]string{
			"pf": fmt.Sprintf("%d\thooknum:\t%d\tprio:\t%d", want.Pf, want.Hooknum, want.Priority),
		})
	default:
		t.Fatalf("link type %q; regenerate the attach fixture", want.Type)
	}
}
