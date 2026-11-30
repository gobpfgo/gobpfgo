// SPDX-License-Identifier: LGPL-2.1-only

// Command step09 shows pinning across two processes. "pin" loads a
// tracepoint program that counts this process's openat calls in a map the
// loader pins under /sys/fs/bpf/gobpfgo-tutorial, opens five files, pins the
// link and exits. "reuse", run next as a second process, loads the same
// object, which reuses the pinned map, reads the count the first process
// left, opens the pinned link, then removes every pin and the directory.
// Run both as root from this directory, after make in examples/.
package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"github.com/gobpfgo/gobpfgo/bpf"
	"github.com/gobpfgo/gobpfgo/libbpf"
)

const (
	// pinRoot is this example's directory on bpffs.
	pinRoot = "/sys/fs/bpf/gobpfgo-tutorial"
	// mapPin is where LIBBPF_PIN_BY_NAME puts open_count: the pin root, a
	// slash and the map's name.
	mapPin = pinRoot + "/open_count"
	// linkPin is where the pin mode pins the tracepoint link.
	linkPin = pinRoot + "/count_link"
	// opens is how many files the pin mode opens.
	opens = 5
)

func main() {
	mode := ""
	if len(os.Args) == 2 {
		mode = os.Args[1]
	}
	var err error
	switch mode {
	case "pin":
		err = pin()
	case "reuse":
		err = reuse()
	default:
		err = fmt.Errorf("usage: step09 pin|reuse, not %q", mode)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "step09:", err)
		os.Exit(1)
	}
}

// open opens the object with its pin root set, so the load pins open_count
// at mapPin or reuses the map already pinned there.
func open() (*bpf.Object, error) {
	root := pinRoot
	return bpf.OpenFile("pinned_count.bpf.o", &libbpf.BpfObjectOpenOpts{PinRootPath: &root})
}

// pin loads, attaches and counts, then pins the link and exits, leaving the
// map and the link pinned. If it fails, it removes what it pinned.
func pin() (err error) {
	switch _, err := os.Stat(pinRoot); {
	case err == nil:
		return fmt.Errorf("%s exists: run the reuse mode, or remove it with rm -r", pinRoot)
	case !errors.Is(err, fs.ErrNotExist):
		return err
	}
	defer func() {
		if err != nil {
			removePins()
		}
	}()

	obj, err := open()
	if err != nil {
		return err
	}
	defer obj.Close()

	// Count only this process: target_tgid is the only .rodata variable.
	tgid := binary.NativeEndian.AppendUint32(nil, uint32(os.Getpid()))
	if err := obj.Map(".rodata").SetInitialValue(tgid); err != nil {
		return err
	}
	// The load creates open_count, creates the pin root, and pins the map.
	if err := obj.Load(); err != nil {
		return err
	}

	counter := obj.Map("open_count")
	prog := obj.Program("count_openat")
	if counter == nil || prog == nil {
		return errors.New("the object lacks open_count or count_openat")
	}
	// Read the kernel's IDs now: once the program is attached, every file
	// this process opens, /proc included, adds to the count.
	mapID, err := fdinfo(counter.FD(), "map_id")
	if err != nil {
		return err
	}
	progID, err := fdinfo(prog.FD(), "prog_id")
	if err != nil {
		return err
	}
	fmt.Printf("pin: map open_count id %s pinned at %s: %t\n", mapID, counter.PinPath(), counter.IsPinned())
	fmt.Printf("pin: program count_openat id %s\n", progID)

	link, err := prog.AttachTracepoint("syscalls", "sys_enter_openat")
	if err != nil {
		return err
	}
	defer link.Destroy()

	if err := openFiles(opens); err != nil {
		return err
	}
	count, err := readCount(counter)
	if err != nil {
		return err
	}
	fmt.Printf("pin: opens counted: %d\n", count)

	if err := link.Pin(linkPin); err != nil {
		return err
	}
	fmt.Printf("pin: link pinned at %s\n", link.PinPath())

	// Destroy closes this process's link descriptor. The pin holds another
	// reference, so the link stays and the program stays attached. Close
	// closes the map and program descriptors; the map pin keeps the map.
	link.Destroy()
	obj.Close()
	fmt.Println("pin: link destroyed and object closed; the pins remain")
	return nil
}

// reuse loads the same object, which reuses the pinned map, reads the count,
// opens the pinned link, then removes the pins and the pin root. It removes
// them on failure too.
func reuse() error {
	if _, err := os.Stat(pinRoot); err != nil {
		return fmt.Errorf("run the pin mode first: %w", err)
	}
	defer removePins()

	obj, err := open()
	if err != nil {
		return err
	}
	defer obj.Close()

	// This process only reads the map, so the load skips the program.
	prog := obj.Program("count_openat")
	if prog == nil {
		return errors.New("no program named count_openat in the object")
	}
	if err := prog.SetAutoload(false); err != nil {
		return err
	}
	// The map pinned at mapPin has the type, sizes, flags and map_extra of
	// the definition, so the load reuses it instead of creating one.
	if err := obj.Load(); err != nil {
		return err
	}

	counter := obj.Map("open_count")
	if counter == nil {
		return errors.New("no map named open_count in the object")
	}
	mapID, err := fdinfo(counter.FD(), "map_id")
	if err != nil {
		return err
	}
	fmt.Printf("reuse: map open_count id %s reused from %s: %t\n", mapID, counter.PinPath(), counter.IsPinned())
	count, err := readCount(counter)
	if err != nil {
		return err
	}
	fmt.Printf("reuse: opens counted: %d\n", count)

	link, err := bpf.OpenLink(linkPin)
	if err != nil {
		return err
	}
	defer link.Destroy()
	linkType, err := fdinfo(link.FD(), "link_type")
	if err != nil {
		return err
	}
	progID, err := fdinfo(link.FD(), "prog_id")
	if err != nil {
		return err
	}
	fmt.Printf("reuse: link opened from %s: fd %d, type %s, program id %s\n",
		link.PinPath(), link.FD(), linkType, progID)

	// Remove the link's pin, then close the last reference to the link,
	// which detaches the program. Then remove the map's pin and the
	// directory; the map goes when the Object closes its descriptor.
	if err := link.Unpin(); err != nil {
		return err
	}
	link.Destroy()
	if err := counter.Unpin(nil); err != nil {
		return err
	}
	if err := os.Remove(pinRoot); err != nil {
		return err
	}
	fmt.Printf("reuse: unpinned the link and the map, removed %s\n", pinRoot)
	return nil
}

// openFiles opens and closes /etc/hostname n times.
func openFiles(n int) error {
	for range n {
		f, err := os.Open("/etc/hostname")
		if err != nil {
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
	}
	return nil
}

// readCount returns the counter in slot 0 of open_count.
func readCount(counter *bpf.Map) (uint64, error) {
	key := binary.NativeEndian.AppendUint32(nil, 0)
	value := make([]byte, counter.ValueSize())
	if err := counter.Lookup(key, value, 0); err != nil {
		return 0, err
	}
	return binary.NativeEndian.Uint64(value), nil
}

// fdinfo returns a field of /proc/self/fdinfo/<fd>, where the kernel
// describes a map, program or link descriptor.
func fdinfo(fd int, field string) (string, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", fd))
	if err != nil {
		return "", err
	}
	for line := range strings.Lines(string(data)) {
		name, value, ok := strings.Cut(line, ":")
		if ok && name == field {
			return strings.TrimSpace(value), nil
		}
	}
	return "", fmt.Errorf("no %s in the fdinfo of descriptor %d", field, fd)
}

// removePins removes the pins this example makes and its pin root, where
// they exist. A pin is a file on bpffs; unlinking it is what Unpin does.
func removePins() {
	for _, path := range []string{linkPin, mapPin, pinRoot} {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			fmt.Fprintln(os.Stderr, "step09: cleanup:", err)
		}
	}
}
