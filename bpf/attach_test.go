// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package bpf_test

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/gobpfgo/gobpfgo/bpf"
	"github.com/gobpfgo/gobpfgo/libbpf"
	"golang.org/x/sys/unix"
)

// The root tests in this file attach through the object layer as the core
// package's tests attach through the core: tcx.bpf.o to the loopback
// interface, netkit.bpf.o to a netkit pair made with iproute2,
// netfilter.bpf.o to the IPv4 LOCAL_OUT hook, ksyscall.bpf.o to getpid and
// tracing_multi.bpf.o to the getres?id handlers. Each Link must have a
// descriptor, which Destroy leaves at -1, and a fixture that counts must
// count while attached and stop after Destroy. They skip when bpf() is not
// permitted, and with the kernel's errno when the kernel BTF shows it
// lacks the attach or program type.

// netTestPort and netTestPayloadLen describe the UDP datagram tcx.bpf.o
// counts by destination port and netfilter.bpf.o by IPv4 length, the
// 77-byte payload with the 20-byte IPv4 and 8-byte UDP headers.
const (
	netTestPort       = 4242
	netTestPayloadLen = 77
)

// TestAttachTcx attaches the tcx/ingress program of tcx.bpf.o with nil
// options and the tcx/egress one with zero options to the loopback
// interface through AttachTcx. Each Link must be a tcx link of the program
// on loopback in its direction, the program must count a datagram that
// crosses loopback, and none after Destroy. The libbpf package's test runs
// alongside and sends the same datagram, so a run may count more than one.
func TestAttachTcx(t *testing.T) {
	obj := loadObject(t, progsDir+"/tcx.bpf.o")
	counts := obj.Map("counts")
	lo := loopbackIndex(t)

	tests := []struct {
		program, direction string
		opts               *libbpf.BpfTcxOpts
	}{
		{"tcx_ingress", "ingress", nil},
		{"tcx_egress", "egress", &libbpf.BpfTcxOpts{}},
	}
	for _, tt := range tests {
		t.Run(tt.program, func(t *testing.T) {
			prog := obj.Program(tt.program)
			link, err := prog.AttachTcx(lo, tt.opts)
			if err != nil {
				skipIfNotPermitted(t, "tcx attach", err)
				skipIfKernelLacksAttachType(t, "BPF_TCX_INGRESS", err)
				t.Fatalf("AttachTcx: %v", err)
			}
			checkDatagramRuns(t, counts, link, prog, "tcx", map[string]string{
				"ifindex":     strconv.Itoa(lo),
				"attach_type": fdinfoAttachType(prog, tt.direction),
			})
		})
	}
}

// TestAttachNetkit creates a netkit pair and attaches the netkit/primary
// program of netkit.bpf.o with nil options and the netkit/peer one with
// zero options through AttachNetkit on the primary's ifindex. Each Link
// must be a netkit link of the program: the kernel attaches the peer
// program to the peer device, whose ifindex the link reports. The programs
// count nothing. It skips when the kernel BTF has no netkit attach type and
// when iproute2 or the kernel cannot make the pair.
func TestAttachNetkit(t *testing.T) {
	obj := loadObject(t, progsDir+"/netkit.bpf.o")
	skipIfKernelLacksAttachType(t, "BPF_NETKIT_PRIMARY", nil)
	primary, peer := createNetkitPair(t)

	tests := []struct {
		program, direction string
		ifindex            int
		opts               *libbpf.BpfNetkitOpts
	}{
		{"netkit_primary", "primary", primary, nil},
		{"netkit_peer", "peer", peer, &libbpf.BpfNetkitOpts{}},
	}
	for _, tt := range tests {
		t.Run(tt.program, func(t *testing.T) {
			prog := obj.Program(tt.program)
			link, err := prog.AttachNetkit(primary, tt.opts)
			if err != nil {
				skipIfNotPermitted(t, "netkit attach", err)
				t.Fatalf("AttachNetkit: %v", err)
			}
			checkLinkDestroy(t, link, "netkit", prog, map[string]string{
				"ifindex":     strconv.Itoa(tt.ifindex),
				"attach_type": fdinfoAttachType(prog, tt.direction),
			})
		})
	}
}

// TestAttachNetfilter attaches the netfilter program of netfilter.bpf.o to
// the IPv4 LOCAL_OUT hook through AttachNetfilter. The Link must be a
// netfilter link on that hook, and the program must count a datagram of
// its length and none after Destroy. Other host traffic of that length may
// add runs, so the count must grow, not be exact. Nil options, a zero
// protocol family, must return the kernel's EAFNOSUPPORT and no Link.
func TestAttachNetfilter(t *testing.T) {
	skipIfKernelLacksProgType(t, "BPF_PROG_TYPE_NETFILTER")
	obj := loadObject(t, progsDir+"/netfilter.bpf.o")
	prog := obj.Program("nf_local_out")

	opts := &libbpf.BpfNetfilterOpts{Pf: unix.NFPROTO_IPV4, Hooknum: unix.NF_INET_LOCAL_OUT, Priority: -128}
	link, err := prog.AttachNetfilter(opts)
	if err != nil {
		skipIfNotPermitted(t, "netfilter attach", err)
		skipIfKernelLacksAttachType(t, "BPF_NETFILTER", err)
		t.Fatalf("AttachNetfilter: %v", err)
	}
	// The kernel prints the hook on one line, so the "pf" key holds the
	// rest of it.
	checkDatagramRuns(t, obj.Map("counts"), link, prog, "netfilter", map[string]string{
		"pf": fmt.Sprintf("%d\thooknum:\t%d\tprio:\t%d", opts.Pf, opts.Hooknum, opts.Priority),
	})

	link, err = prog.AttachNetfilter(nil)
	if link != nil {
		link.Destroy()
		t.Fatal("AttachNetfilter with nil options returned a Link")
	}
	checkCoreErrno(t, "AttachNetfilter with nil options", err, unix.EAFNOSUPPORT)
}

// ksyscallCalls is how many getpid calls TestAttachKsyscall makes per
// attach.
const ksyscallCalls = 3

// TestAttachKsyscall loads ksyscall.bpf.o, limits its counter to this
// process, and attaches its ksyscall/getpid program with nil options and
// its kretsyscall/getpid program with Retprobe through AttachKsyscall.
// Every getpid call must run the attached program, and none after Destroy.
func TestAttachKsyscall(t *testing.T) {
	obj := loadObject(t, progsDir+"/ksyscall.bpf.o")
	tgid := binary.NativeEndian.AppendUint32(nil, uint32(os.Getpid()))
	if err := obj.Map("target_tgid").Update(make([]byte, 4), tgid, 0); err != nil {
		t.Fatalf("Update target_tgid: %v", err)
	}
	counts := obj.Map("counts")

	tests := []struct {
		name, program string
		opts          *libbpf.BpfKsyscallOpts
	}{
		{"entry", "handle_ksyscall", nil},
		{"return", "handle_kretsyscall", &libbpf.BpfKsyscallOpts{Retprobe: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			link, err := obj.Program(tt.program).AttachKsyscall("getpid", tt.opts)
			if err != nil {
				skipIfNotPermitted(t, "ksyscall attach", err)
				t.Fatalf("AttachKsyscall: %v", err)
			}
			if link.FD() < 0 {
				link.Destroy()
				t.Fatalf("link FD = %d", link.FD())
			}
			start := counter(t, counts)
			for range ksyscallCalls {
				unix.Getpid()
			}
			if runs := counter(t, counts) - start; runs < ksyscallCalls {
				t.Errorf("%d getpid calls ran the program %d times", ksyscallCalls, runs)
			}

			link.Destroy()
			if link.FD() != -1 {
				t.Errorf("link FD after Destroy = %d, want -1", link.FD())
			}
			start = counter(t, counts)
			unix.Getpid()
			if runs := counter(t, counts) - start; runs != 0 {
				t.Errorf("a getpid call after Destroy ran the program %d times", runs)
			}
		})
	}
}

// tracingMultiCalls is how many getresuid and getresgid calls
// TestAttachTracingMulti makes each.
const tracingMultiCalls = 3

// TestAttachTracingMulti attaches the bare fentry.multi program of
// tracing_multi.bpf.o through AttachTracingMulti with the pattern of the
// architecture's getresuid and getresgid handlers and nil options. The Link
// must be a tracing multi link of the program's attach type, and each call
// of either system call must run the program. It skips on a kernel without
// tracing multi links, before Linux 7.2, and on one without the ftrace
// direct calls the link needs.
func TestAttachTracingMulti(t *testing.T) {
	pattern := tracingMultiPattern(t)
	obj := openObject(t, progsDir+"/tracing_multi.bpf.o")
	if err := obj.Load(); err != nil {
		skipIfNotPermitted(t, "bpf()", err)
		skipIfKernelLacksAttachType(t, "BPF_TRACE_FENTRY_MULTI", err)
		t.Fatalf("Load tracing_multi.bpf.o: %v", err)
	}
	prog := obj.Program("fentry_multi_bare")
	counts := obj.Map("counts")

	link, err := prog.AttachTracingMulti(pattern, nil)
	if errors.Is(err, unix.EOPNOTSUPP) {
		t.Skipf("kernel cannot create tracing multi links: %v", err)
	}
	if err != nil {
		t.Fatalf("AttachTracingMulti %s: %v", pattern, err)
	}
	if link.FD() < 0 {
		link.Destroy()
		t.Fatalf("link FD = %d", link.FD())
	}
	start := counter(t, counts)
	for range tracingMultiCalls {
		unix.Getresuid()
		unix.Getresgid()
	}
	if runs, want := counter(t, counts)-start, uint64(2*tracingMultiCalls); runs < want {
		t.Errorf("%d getresuid and getresgid calls ran the program %d times, want at least %d", want, runs, want)
	}
	checkLinkDestroy(t, link, "tracing_multi", prog, map[string]string{
		"attach_type": strconv.Itoa(int(prog.ExpectedAttachType())),
	})
}

// tracingMultiPattern returns the pattern of the running architecture's
// getresuid and getresgid handlers, which tracing_multi.bpf.o's sections
// name too; system calls without arguments, such as getpid, have no BTF
// function.
func tracingMultiPattern(t *testing.T) string {
	t.Helper()

	switch runtime.GOARCH {
	case "amd64":
		return "__x64_sys_getres?id"
	case "arm64":
		return "__arm64_sys_getres?id"
	}
	t.Skipf("tracing_multi.bpf.o has no programs for %s", runtime.GOARCH)
	return ""
}

// checkDatagramRuns sends one datagram to the loopback address and requires
// counts to grow, then checks and destroys link with checkLinkDestroy and
// requires another datagram to add no run.
func checkDatagramRuns(t *testing.T, counts *bpf.Map, link *bpf.Link, prog *bpf.Program, linkType string, want map[string]string) {
	t.Helper()

	start := counter(t, counts)
	sendLoopbackDatagram(t)
	if runs := counter(t, counts) - start; runs < 1 {
		t.Errorf("one datagram counted %d runs, want at least 1", runs)
	}
	checkLinkDestroy(t, link, linkType, prog, want)

	start = counter(t, counts)
	sendLoopbackDatagram(t)
	if runs := counter(t, counts) - start; runs != 0 {
		t.Errorf("a datagram after Destroy counted %d runs, want 0", runs)
	}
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

	return interfaceIndex(t, "lo")
}

// interfaceIndex returns the ifindex of the interface name.
func interfaceIndex(t *testing.T, name string) int {
	t.Helper()

	iface, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatalf("interface %s: %v", name, err)
	}
	return iface.Index
}

// fdinfoAttachType returns the attach_type value a tcx or netkit link's
// fdinfo prints for prog: the number and the hook direction in parentheses.
func fdinfoAttachType(prog *bpf.Program, direction string) string {
	return fmt.Sprintf("%d (%s)", prog.ExpectedAttachType(), direction)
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
// peer ifindex. Its names differ from the libbpf package's pair, whose test
// binary may run at the same time. It skips the test when the ip tool is
// missing, when its link help does not list the netkit type, or when the
// kernel refuses to create the pair, with the tool's output.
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

	primaryName := fmt.Sprintf("gbnkp%d", os.Getpid())
	peerName := fmt.Sprintf("gbnkq%d", os.Getpid())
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
