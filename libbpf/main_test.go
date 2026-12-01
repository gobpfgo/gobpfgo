// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

// connectHelperEnv, when set to an address, makes the test binary open one
// TCP connection to it and exit instead of running the tests, so a test can
// start a process that connects from another cgroup; see
// connectFromCgroup.
const connectHelperEnv = "GOBPFGO_TEST_CONNECT"

func TestMain(m *testing.M) {
	if addr := os.Getenv(connectHelperEnv); addr != "" {
		os.Exit(connectHelper(addr))
	}
	if path := os.Getenv(transcriptChildEnv); path != "" {
		os.Exit(transcriptChild(path))
	}
	if spec := os.Getenv(memlockChildEnv); spec != "" {
		os.Exit(memlockChild(spec))
	}
	if os.Getenv(tokenChildEnv) != "" {
		os.Exit(tokenChild())
	}
	os.Exit(m.Run())
}

// connectHelper opens a TCP connection to addr and closes it. It returns
// the exit status.
func connectHelper(addr string) int {
	conn, err := net.Dial("tcp4", addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	conn.Close()
	return 0
}

// connectTimeout bounds the connect helper and the wait for its
// connection.
const connectTimeout = 30 * time.Second

// connectFromCgroup starts the test binary in the cgroup cgroupFD, where it
// opens one TCP connection to a listener of the test on loopback, so the
// connecting socket belongs to that cgroup. It returns once the process has
// exited and the connection was accepted, or the error of either, within
// connectTimeout.
func connectFromCgroup(cgroupFD int) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), connectTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, self)
	cmd.Env = append(os.Environ(), connectHelperEnv+"="+ln.Addr().String())
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: cgroupFD}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("connect helper: %w: %s", err, out)
	}
	if err := ln.SetDeadline(time.Now().Add(connectTimeout)); err != nil {
		return err
	}
	conn, err := ln.Accept()
	if err != nil {
		return err
	}
	return conn.Close()
}
