// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// usdtSectionWarning is libbpf's warning for a usdt section it cannot parse.
func usdtSectionWarning(sec string) string {
	return fmt.Sprintf("invalid section '%s', expected SEC(\"usdt/<path>:<provider>:<name>\")", sec)
}

// TestParseUsdtSection checks the usdt section parser against what glibc's
// sscanf gives for libbpf's "usdt/%m[^:]:%m[^:]:%m[^:]" format: a field ends
// at a ':', an empty field ends the scan, and the text after the third field
// is ignored, so a name with a ':' is cut there rather than refused.
func TestParseUsdtSection(t *testing.T) {
	for _, tt := range []struct {
		sec                  string
		path, provider, name string
		n                    int
	}{
		{"usdt", "", "", "", 0},
		{"usdt/", "", "", "", 0},
		{"usdt.s", "", "", "", 0},
		{"usdt.s/bin:gobpfgo:loop", "", "", "", 0},
		{"usdt/:gobpfgo:loop", "", "", "", 0},
		{"usdt/bin", "bin", "", "", 1},
		{"usdt/bin:", "bin", "", "", 1},
		{"usdt/bin::loop", "bin", "", "", 1},
		{"usdt/bin:gobpfgo", "bin", "gobpfgo", "", 2},
		{"usdt/bin:gobpfgo:", "bin", "gobpfgo", "", 2},
		{"usdt/bin:gobpfgo:loop", "bin", "gobpfgo", "loop", 3},
		{"usdt//abs/bin:gobpfgo:loop", "/abs/bin", "gobpfgo", "loop", 3},
		{"usdt/bin:gobpfgo:lo:op", "bin", "gobpfgo", "lo", 3},
		{"usdt/bin:gobpfgo:loop:", "bin", "gobpfgo", "loop", 3},
		{"usdt/a b:c d:e\nf", "a b", "c d", "e\nf", 3},
	} {
		path, provider, name, n := parseUsdtSection(tt.sec)
		if path != tt.path || provider != tt.provider || name != tt.name || n != tt.n {
			t.Errorf("parseUsdtSection(%q) = %q, %q, %q, %d, want %q, %q, %q, %d",
				tt.sec, path, provider, name, n, tt.path, tt.provider, tt.name, tt.n)
		}
	}
}

// TestBpfProgramAttachUsdtSectionErrors checks the automatic attach's own
// refusals, for a program with a descriptor no process has: the bare usdt
// section is EOPNOTSUPP, and every usdt.s section and every usdt section
// without three fields is EINVAL with libbpf's warning as the Log.
func TestBpfProgramAttachUsdtSectionErrors(t *testing.T) {
	const op = "bpf_program__attach"

	t.Run("usdt", func(t *testing.T) {
		checkSectionAttach(t, bareSectionAttach{"usdt", op, unix.EOPNOTSUPP})
	})
	for _, sec := range []string{
		"usdt.s", "usdt.s/bin:gobpfgo:loop", "usdt/", "usdt/bin", "usdt/bin:",
		"usdt/bin:gobpfgo", "usdt/bin:gobpfgo:", "usdt/bin::loop", "usdt/:gobpfgo:loop",
	} {
		t.Run(sec, func(t *testing.T) {
			prog := fakeLoadedProgram()
			setSection(prog, sec)
			link, err := BpfProgramAttach(prog)
			checkAttachError(t, link, err, op, unix.EINVAL)

			var e *Error
			if errors.As(err, &e) && e.Log != usdtSectionWarning(sec) {
				t.Errorf("log = %q, want %q", e.Log, usdtSectionWarning(sec))
			}
		})
	}
}

// usdtSectionProgram opens the USDT fixture and returns its program in
// section sec with a descriptor no process has, as if it were loaded. The
// descriptor is taken back before the object closes.
func usdtSectionProgram(t *testing.T, sec string) *BpfProgram {
	t.Helper()

	obj := openUsdtObject(t)
	prog := BpfObjectFindProgramByName(obj, "handle_loop")
	prog.fd = fakeLoadedProgram().fd
	t.Cleanup(func() { prog.fd = -1 })
	setSection(prog, sec)
	return prog
}

// TestBpfProgramAttachUsdtSectionFields checks that the fields of a usdt
// section reach BpfProgramAttachUsdt: a path without a '/' is searched for
// in PATH, and the provider and the name, cut at a ':', are looked up in the
// target's notes. No probe is found, so nothing reaches the kernel.
func TestBpfProgramAttachUsdtSectionFields(t *testing.T) {
	const op = "bpf_program__attach_usdt"
	t.Setenv("PATH", t.TempDir())
	target := checkedInUsdtTarget(t, usdtTargetPath)
	notFound := func(provider, name string) string {
		return fmt.Sprintf("%s:%s: %v", provider, name, unix.ENOENT)
	}

	for _, tt := range []struct {
		name, sec, path, logSuffix string
	}{
		{"path search", "usdt/gobpfgo_no_such_binary:gobpfgo:loop", "gobpfgo_no_such_binary", "gobpfgo_no_such_binary not found in the search path"},
		{"name", "usdt/" + target + ":gobpfgo:nosuch", target, notFound("gobpfgo", "nosuch")},
		{"name cut at a colon", "usdt/" + target + ":gobpfgo:nosuch:loop", target, notFound("gobpfgo", "nosuch")},
		{"provider", "usdt/" + target + ":nosuch:loop:", target, notFound("nosuch", "loop")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			link, err := BpfProgramAttach(usdtSectionProgram(t, tt.sec))
			checkAttachError(t, link, err, op, unix.ENOENT)

			var e *Error
			if errors.As(err, &e) && (e.Path != tt.path || !strings.HasSuffix(e.Log, tt.logSuffix)) {
				t.Errorf("error path %q, log %q, want path %q and a log ending in %q", e.Path, e.Log, tt.path, tt.logSuffix)
			}
		})
	}
}

// TestBpfProgramAttachUsdtSection rewrites the loaded fixture's section to
// name the checked-in target by its absolute path, attaches through
// BpfProgramAttach and fires the call sites. The automatic attach traces
// every process with no USDT cookie, so the records carry cookie 0, and the
// destroyed link records nothing more. The same section with a fourth field,
// which the parser ignores, then attaches the same probe. Without BPF
// cookies, as on 5.10, an attach for every process to a position-independent
// executable is EOPNOTSUPP, as in libbpf.
func TestBpfProgramAttachUsdtSection(t *testing.T) {
	obj, prog := loadUsdtObject(t)
	target := startUsdtTarget(t, checkedInUsdtTarget(t, usdtTargetPath))
	sec := fmt.Sprintf("usdt/%s:%s:%s", target.path, usdtProvider, usdtName)

	setSection(prog, sec)
	link, err := BpfProgramAttach(prog)
	if !featBpfCookie.supported() {
		checkAttachErrno(t, link, err, unix.EOPNOTSUPP)
		return
	}
	if err != nil {
		t.Fatalf("attach %s: %v", sec, err)
	}
	t.Cleanup(func() { BpfLinkDestroy(link) })
	checkUsdtMapsCookie(t, obj, link.usdt, target.path, 0)
	target.trigger(t)
	checkLoopRecordsCookie(t, obj, 1, 1, 0)

	BpfLinkDestroy(link)
	target.trigger(t)
	checkLoopRecordsCookie(t, obj, 1, 1, 0)

	setSection(prog, sec+":ignored")
	again, err := BpfProgramAttach(prog)
	if err != nil {
		t.Fatalf("attach %s:ignored: %v", sec, err)
	}
	t.Cleanup(func() { BpfLinkDestroy(again) })
	target.trigger(t)
	checkLoopRecordsCookie(t, obj, 3, 2, 0)
}
