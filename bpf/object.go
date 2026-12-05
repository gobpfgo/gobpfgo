// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package bpf

import (
	"errors"
	"io/fs"
	"path"
	"slices"
	"strings"

	"github.com/gobpfgo/gobpfgo/libbpf"
)

// ErrClosed is returned by a method with an error result that is called on a
// closed Object, or on a Program or Map of a closed Object. Check it with
// errors.Is.
var ErrClosed = errors.New("bpf: object is closed")

// Object is an opened BPF object file and the Programs and Maps it defines.
//
// The Object owns the core object. Load creates the kernel descriptors and
// Close releases them; Close is the only call that ends the lifetime. The
// Programs and Maps are views into the Object and own nothing: after Close
// their methods with an error result return ErrClosed and their accessors
// return a zero value, -1 for a descriptor. A Link created from a Program is
// not owned by the Object and stays attached after Close until the caller
// destroys it.
//
// An Object is not safe for concurrent use: Prepare, Load, Pin and Close,
// and every call that changes the Object or one of its Maps, run one at a
// time, and Close must not run while another goroutine uses the Object or
// one of its children. The element operations of its Maps are the exception:
// they may run concurrently with each other, as Map describes.
type Object struct {
	obj      *libbpf.BpfObject
	programs []*Program
	maps     []*Map
	closed   bool
}

// OpenFile opens the BPF ELF object at path and describes its programs and
// maps without touching the kernel. opts may be nil. The caller must call
// Close when done. A failed open returns the core *libbpf.Error unchanged.
func OpenFile(path string, opts *libbpf.BpfObjectOpenOpts) (*Object, error) {
	obj, err := libbpf.BpfObjectOpenFile(path, opts)
	if err != nil {
		return nil, err
	}
	return newObject(obj), nil
}

// OpenMem opens a BPF ELF object from data, like OpenFile. The object is
// named "mem" unless opts sets ObjectName. The caller must call Close.
func OpenMem(data []byte, opts *libbpf.BpfObjectOpenOpts) (*Object, error) {
	obj, err := libbpf.BpfObjectOpenMem(data, opts)
	if err != nil {
		return nil, err
	}
	return newObject(obj), nil
}

// OpenFS opens the BPF ELF object name inside fsys, like OpenMem, so an
// object embedded with go:embed is opened without a file on disk. The
// object is named after the last element of name up to the first dot, as
// OpenFile names it, unless opts sets ObjectName; opts is copied, not
// changed. fsys is read once and not retained: the caller may drop it after
// the call, and the object keeps what it needs. An error from fsys is
// returned as it is, fs.ErrNotExist for a missing name included.
func OpenFS(fsys fs.FS, name string, opts *libbpf.BpfObjectOpenOpts) (*Object, error) {
	data, err := fs.ReadFile(fsys, name)
	if err != nil {
		return nil, err
	}
	var o libbpf.BpfObjectOpenOpts
	if opts != nil {
		o = *opts
	}
	if o.ObjectName == nil {
		base := path.Base(name)
		if i := strings.IndexByte(base, '.'); i >= 0 {
			base = base[:i]
		}
		o.ObjectName = &base
	}
	obj, err := libbpf.BpfObjectOpenMem(data, &o)
	if err != nil {
		return nil, err
	}
	return newObject(obj), nil
}

// newObject wraps obj and creates one wrapper per program and map, in the
// core iteration order. The core fixes both lists at open, so the wrappers
// are created once and returned by every later call.
func newObject(obj *libbpf.BpfObject) *Object {
	o := &Object{obj: obj}
	for p := libbpf.BpfObjectNextProgram(obj, nil); p != nil; p = libbpf.BpfObjectNextProgram(obj, p) {
		o.programs = append(o.programs, &Program{prog: p, obj: o})
	}
	for m := libbpf.BpfObjectNextMap(obj, nil); m != nil; m = libbpf.BpfObjectNextMap(obj, m) {
		o.maps = append(o.maps, &Map{m: m, obj: o})
	}
	return o
}

// live returns the core object, or nil for a nil or closed Object. The core
// accessors return their zero value for nil.
func (o *Object) live() *libbpf.BpfObject {
	if o == nil || o.closed {
		return nil
	}
	return o.obj
}

// isClosed reports whether Close has been called. A nil Object is not
// closed; its methods pass nil to the core, which rejects it.
func (o *Object) isClosed() bool {
	return o != nil && o.closed
}

// Name returns the object name, or an empty string after Close.
func (o *Object) Name() string {
	return libbpf.BpfObjectName(o.live())
}

// BTF returns the object's parsed BTF, or nil when the object has none and
// after Close. The Btf is borrowed from the Object: do not free it or use it
// after Close.
func (o *Object) BTF() *libbpf.Btf {
	return libbpf.BpfObjectBTF(o.live())
}

// TokenFD returns the descriptor of the BPF token Prepare or Load derived
// for the Object, as libbpf.BpfObjectOpenOpts.BpfTokenPath describes, or -1
// when it has none and after Close. The Object owns the token and Close
// closes it. See libbpf.BpfObjectTokenFD.
func (o *Object) TokenFD() int {
	return libbpf.BpfObjectTokenFD(o.live())
}

// Load creates the object's maps and loads its programs into the kernel. It
// returns ErrClosed after Close; a load failure returns the core
// *libbpf.Error, which carries the verifier log when the kernel produced one.
//
// An Object loads only once: a second Load returns EINVAL with "load can't
// be attempted twice" in the log, whether the first one succeeded or
// failed. A failed Load leaves the Object unloaded, with every map and
// program descriptor closed, including the map placeholders and the maps
// ReuseFD put in place, and the BTF fixups it applied stay in the object
// BTF. Its Maps still count as
// created: SetInitialValue returns EBUSY and the element operations EINVAL.
// Close the failed Object as usual. See libbpf.BpfObjectLoad.
func (o *Object) Load() error {
	if o.isClosed() {
		return ErrClosed
	}
	return libbpf.BpfObjectLoad(o.live())
}

// Prepare creates the object's maps and relocates the code of its programs
// without loading them, the first half of Load, which then loads the AUTO
// programs from the prepared code. A prepared Object can load a MANUAL
// program with Program.Load before Object.Load. Prepare runs only once: a
// second Prepare, and a Prepare after Load, returns EINVAL with "prepare
// loading can't be attempted twice" in the log, whether the first call
// succeeded or failed. It returns ErrClosed after Close and the core
// *libbpf.Error otherwise; a failed Prepare leaves the Object as a failed
// Load does. See libbpf.BpfObjectPrepare.
func (o *Object) Prepare() error {
	if o.isClosed() {
		return ErrClosed
	}
	return libbpf.BpfObjectPrepare(o.live())
}

// Close closes the core object and its map, program and BTF descriptors,
// and marks the Object closed. Programs and Maps of the Object stop working,
// as described on Object; Links stay attached until destroyed. Close is
// idempotent, safe on a nil Object, and always returns nil; the error result
// lets Object satisfy io.Closer.
func (o *Object) Close() error {
	if o == nil || o.closed {
		return nil
	}
	libbpf.BpfObjectClose(o.obj)
	o.closed = true
	o.programs = nil
	o.maps = nil
	return nil
}

// Programs returns the object's programs in ELF order, without the .text
// subprograms. Every call returns the same Program values in a new slice. It
// returns nil after Close.
func (o *Object) Programs() []*Program {
	if o.live() == nil {
		return nil
	}
	return slices.Clone(o.programs)
}

// Maps returns the object's maps in core order: the .maps definitions, the
// internal data, .kconfig and per-CPU maps and the struct_ops maps. Every
// call returns the same Map values in a new slice. It returns nil after
// Close.
func (o *Object) Maps() []*Map {
	if o.live() == nil {
		return nil
	}
	return slices.Clone(o.maps)
}

// Program returns the program named name, or nil when there is none or the
// Object is closed. The result is the same value Programs returns.
func (o *Object) Program(name string) *Program {
	prog := libbpf.BpfObjectFindProgramByName(o.live(), name)
	if prog == nil {
		return nil
	}
	for _, p := range o.programs {
		if p.prog == prog {
			return p
		}
	}
	return nil
}

// Map returns the map named name, or nil when there is none or the Object is
// closed. A name starting with a dot selects an internal map by section, such
// as ".data" or ".kconfig". The result is the same value Maps returns.
func (o *Object) Map(name string) *Map {
	bpfMap := libbpf.BpfObjectFindMapByName(o.live(), name)
	if bpfMap == nil {
		return nil
	}
	for _, m := range o.maps {
		if m.m == bpfMap {
			return m
		}
	}
	return nil
}

// Pin pins every map at path/<map-name> and every program at
// path/<program-name> on bpffs. It returns ErrClosed after Close and the core
// *libbpf.Error otherwise; a failed program pin undoes the map pins.
func (o *Object) Pin(path string) error {
	if o.isClosed() {
		return ErrClosed
	}
	return libbpf.BpfObjectPin(o.live(), path)
}

// Unpin removes the program and map pins Pin created under path. It returns
// ErrClosed after Close and the core *libbpf.Error otherwise.
func (o *Object) Unpin(path string) error {
	if o.isClosed() {
		return ErrClosed
	}
	return libbpf.BpfObjectUnpin(o.live(), path)
}

// PinMaps pins every map Prepare or Load created on bpffs: at
// path/<map-name> when path is set, with the dots in the result turned into
// underscores, and at each map's stored pin path, which Map.PinPath
// returns, when path is nil, skipping the maps without one. A map left out
// with Map.SetAutocreate gets no pin, and a failed pin undoes the pins of
// this call. It returns ErrClosed after Close and the core *libbpf.Error
// otherwise: ENOENT before Prepare or Load, and EINVAL for a map without a
// descriptor after a failed one. See libbpf.BpfObjectPinMaps.
func (o *Object) PinMaps(path *string) error {
	if o.isClosed() {
		return ErrClosed
	}
	return libbpf.BpfObjectPinMaps(o.live(), path)
}

// UnpinMaps removes the map pins PinMaps created: under path when path is
// set, and at each map's stored pin path when path is nil, skipping the
// maps without one. The map descriptors stay open. It returns ErrClosed
// after Close and the core *libbpf.Error otherwise. See
// libbpf.BpfObjectUnpinMaps.
func (o *Object) UnpinMaps(path *string) error {
	if o.isClosed() {
		return ErrClosed
	}
	return libbpf.BpfObjectUnpinMaps(o.live(), path)
}

// PinPrograms pins every program of the Object at path/<program-name> on
// bpffs, with the dots in the result turned into underscores. A failed pin
// undoes the pins of this call. It returns ErrClosed after Close and the
// core *libbpf.Error otherwise: ENOENT before Load, also after Prepare, and
// EINVAL for a program without a descriptor, such as a DISABLED program, a
// MANUAL one Program.Load has not loaded, or any program after a failed
// Load. See libbpf.BpfObjectPinPrograms.
func (o *Object) PinPrograms(path string) error {
	if o.isClosed() {
		return ErrClosed
	}
	return libbpf.BpfObjectPinPrograms(o.live(), path)
}

// UnpinPrograms removes the program pins PinPrograms created under path.
// The program descriptors stay open. It returns ErrClosed after Close and
// the core *libbpf.Error otherwise. See libbpf.BpfObjectUnpinPrograms.
func (o *Object) UnpinPrograms(path string) error {
	if o.isClosed() {
		return ErrClosed
	}
	return libbpf.BpfObjectUnpinPrograms(o.live(), path)
}
