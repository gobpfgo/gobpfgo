// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package bpf

import (
	"testing"

	"github.com/gobpfgo/gobpfgo/libbpf"
)

// fixtures is the directory of the BPF objects the tests open.
const fixtures = "../testdata/progs/"

// mapState is what the map accessors of the layer and the core report.
type mapState struct {
	Autocreate bool
	Autoattach bool
	MapExtra   uint64
	NumaNode   uint32
	MaxEntries uint32
}

// layerMapState reads m's state through the layer.
func layerMapState(m *Map) mapState {
	return mapState{m.Autocreate(), m.Autoattach(), m.MapExtra(), m.NumaNode(), m.MaxEntries()}
}

// coreMapState reads the state of the core map m wraps through the core.
func coreMapState(m *Map) mapState {
	c := m.m
	return mapState{
		libbpf.BpfMapAutocreate(c), libbpf.BpfMapAutoattach(c), libbpf.BpfMapMapExtra(c),
		libbpf.BpfMapNumaNode(c), libbpf.BpfMapMaxEntries(c),
	}
}

// progState is what the program accessors of the layer and the core
// report.
type progState struct {
	Type               libbpf.BpfProgType
	Flags              uint32
	Autoload           bool
	Strategy           libbpf.BpfProgLoadStrategy
	LogLevel           uint32
	ExpectedAttachType libbpf.BpfAttachType
}

// layerProgState reads p's state through the layer.
func layerProgState(p *Program) progState {
	return progState{p.Type(), p.Flags(), p.Autoload(), p.LoadStrategy(), p.LogLevel(), p.ExpectedAttachType()}
}

// coreProgState reads the state of the core program p wraps through the
// core.
func coreProgState(p *Program) progState {
	c := p.prog
	return progState{
		libbpf.BpfProgramTypeOf(c), libbpf.BpfProgramFlags(c), libbpf.BpfProgramAutoload(c),
		libbpf.BpfProgramLoadStrategy(c), libbpf.BpfProgramLogLevel(c), libbpf.BpfProgramExpectedAttachType(c),
	}
}

// checkSame fails the test unless the layer and the core report the same
// state, and want when it is not nil.
func checkSame[S comparable](t *testing.T, when, name string, layer, core S, want *S) {
	t.Helper()

	if layer != core {
		t.Errorf("%s %s: layer %+v, core %+v", when, name, layer, core)
	}
	if want != nil && layer != *want {
		t.Errorf("%s %s: %+v, want %+v", when, name, layer, *want)
	}
}

// openFixture opens the object name of the fixtures through the layer and
// closes it when the test ends.
func openFixture(t *testing.T, name string) *Object {
	t.Helper()

	obj, err := OpenFile(fixtures+name, nil)
	if err != nil {
		t.Fatalf("OpenFile %s: %v", name, err)
	}
	t.Cleanup(func() { obj.Close() })
	return obj
}

// TestAccessorsMatchCore checks that each accessor of the layer and the
// core call it forwards see the same state of the same core map or
// program: after the open, after a change through the layer's setters and
// after a change through the core's. It covers autocreate, autoattach,
// map_extra, the NUMA node and the maximum number of entries of every map
// of map_attrs.bpf.o and struct_ops_link.bpf.o, and the type, flags,
// autoload, load strategy, log level and expected attach type of every
// program of load_strategy.bpf.o.
func TestAccessorsMatchCore(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"map_attrs.bpf.o", "struct_ops_link.bpf.o"} {
		obj := openFixture(t, name)
		for _, m := range obj.Maps() {
			checkSame(t, "open", m.Name(), layerMapState(m), coreMapState(m), nil)
		}
	}

	attrs := openFixture(t, "map_attrs.bpf.o")
	bloom := attrs.Map("bloom")
	viaLayer := mapState{Autocreate: false, MapExtra: 11, NumaNode: 2, MaxEntries: 64}
	for _, err := range []error{
		bloom.SetAutocreate(viaLayer.Autocreate), bloom.SetMapExtra(viaLayer.MapExtra),
		bloom.SetNumaNode(viaLayer.NumaNode), bloom.SetMaxEntries(viaLayer.MaxEntries),
	} {
		if err != nil {
			t.Fatalf("layer map setter: %v", err)
		}
	}
	checkSame(t, "layer set", "bloom", layerMapState(bloom), coreMapState(bloom), &viaLayer)
	viaCore := mapState{Autocreate: true, MapExtra: 12, NumaNode: 1, MaxEntries: 32}
	for _, err := range []error{
		libbpf.BpfMapSetAutocreate(bloom.m, viaCore.Autocreate), libbpf.BpfMapSetMapExtra(bloom.m, viaCore.MapExtra),
		libbpf.BpfMapSetNumaNode(bloom.m, viaCore.NumaNode), libbpf.BpfMapSetMaxEntries(bloom.m, viaCore.MaxEntries),
	} {
		if err != nil {
			t.Fatalf("core map setter: %v", err)
		}
	}
	checkSame(t, "core set", "bloom", layerMapState(bloom), coreMapState(bloom), &viaCore)

	cc := openFixture(t, "struct_ops_link.bpf.o").Map("gobpfgo_cc_link")
	if err := cc.SetAutoattach(false); err != nil {
		t.Fatalf("SetAutoattach: %v", err)
	}
	checkSame(t, "layer set", "autoattach", cc.Autoattach(), libbpf.BpfMapAutoattach(cc.m), new(false))
	if err := libbpf.BpfMapSetAutoattach(cc.m, true); err != nil {
		t.Fatalf("BpfMapSetAutoattach: %v", err)
	}
	checkSame(t, "core set", "autoattach", cc.Autoattach(), libbpf.BpfMapAutoattach(cc.m), new(true))

	strategy := openFixture(t, "load_strategy.bpf.o")
	for _, p := range strategy.Programs() {
		checkSame(t, "open", p.Name(), layerProgState(p), coreProgState(p), nil)
	}
	prog := strategy.Program("xdp_auto")
	viaLayerProg := progState{
		Type: libbpf.BPF_PROG_TYPE_SOCKET_FILTER, Flags: libbpf.BPF_F_XDP_HAS_FRAGS,
		Strategy: libbpf.BPF_PROG_LOAD_STRATEGY_MANUAL, LogLevel: 2, ExpectedAttachType: libbpf.BPF_XDP_DEVMAP,
	}
	for _, err := range []error{
		prog.SetType(viaLayerProg.Type), prog.SetFlags(viaLayerProg.Flags),
		prog.SetLoadStrategy(viaLayerProg.Strategy), prog.SetLogLevel(viaLayerProg.LogLevel),
		prog.SetExpectedAttachType(viaLayerProg.ExpectedAttachType),
	} {
		if err != nil {
			t.Fatalf("layer program setter: %v", err)
		}
	}
	checkSame(t, "layer set", "xdp_auto", layerProgState(prog), coreProgState(prog), &viaLayerProg)
	if err := prog.SetAutoload(true); err != nil {
		t.Fatalf("SetAutoload: %v", err)
	}
	viaLayerProg.Autoload, viaLayerProg.Strategy = true, libbpf.BPF_PROG_LOAD_STRATEGY_AUTO
	checkSame(t, "layer autoload", "xdp_auto", layerProgState(prog), coreProgState(prog), &viaLayerProg)

	viaCoreProg := progState{
		Type: libbpf.BPF_PROG_TYPE_XDP, Flags: libbpf.BPF_F_SLEEPABLE,
		Strategy: libbpf.BPF_PROG_LOAD_STRATEGY_DISABLED, LogLevel: 1, ExpectedAttachType: libbpf.BPF_XDP,
	}
	for _, err := range []error{
		libbpf.BpfProgramSetType(prog.prog, viaCoreProg.Type), libbpf.BpfProgramSetFlags(prog.prog, viaCoreProg.Flags),
		libbpf.BpfProgramSetAutoload(prog.prog, false), libbpf.BpfProgramSetLogLevel(prog.prog, viaCoreProg.LogLevel),
		libbpf.BpfProgramSetExpectedAttachType(prog.prog, viaCoreProg.ExpectedAttachType),
	} {
		if err != nil {
			t.Fatalf("core program setter: %v", err)
		}
	}
	checkSame(t, "core set", "xdp_auto", layerProgState(prog), coreProgState(prog), &viaCoreProg)
}

// TestInnerMapWrapsCore checks that Map.InnerMap wraps the core map
// libbpf.BpfMapInnerMap returns for map_in_map.bpf.o's outer_array, with
// the outer map's Object.
func TestInnerMapWrapsCore(t *testing.T) {
	t.Parallel()

	outer := openFixture(t, "map_in_map.bpf.o").Map("outer_array")
	inner, err := outer.InnerMap()
	if err != nil {
		t.Fatalf("InnerMap: %v", err)
	}
	core, err := libbpf.BpfMapInnerMap(outer.m)
	if err != nil || core == nil {
		t.Fatalf("BpfMapInnerMap = %v, %v", core, err)
	}
	if inner.m != core || inner.obj != outer.obj {
		t.Errorf("InnerMap wraps %p of %p, want %p of %p", inner.m, inner.obj, core, outer.obj)
	}
}
