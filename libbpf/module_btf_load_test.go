// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"slices"
	"testing"
)

// loadAllowedModules loads the running kernel's module BTF registry for an
// object with the module allowlist allow and returns the module names it
// holds, in registry order, releasing it afterwards. It skips the test when
// the kernel BTF cannot be read and when the process may not use bpf().
func loadAllowedModules(t *testing.T, allow []string) []string {
	t.Helper()

	obj := &BpfObject{btfModuleAllowlist: allow}
	defer obj.closeModuleBTFs()
	if err := forceVmlinuxBTF(obj); err != nil {
		t.Skipf("kernel BTF: %v", err)
	}
	if err := loadModuleBTFs(obj); err != nil {
		skipIfNotPermitted(t, err)
		t.Fatalf("module BTF registry with allowlist %#v: %v", allow, err)
	}
	names := make([]string, 0, len(obj.btfModules))
	for _, mod := range obj.btfModules {
		if mod.spec == nil || mod.fd <= 0 {
			t.Errorf("module %s has spec %v and descriptor %d", mod.name, mod.spec, mod.fd)
		}
		names = append(names, mod.name)
	}
	return names
}

// TestLoadModuleBTFsAllowlist loads the module BTF registry of the running
// kernel with each kind of allowlist: nil keeps every module, an empty list
// none, a list of one loaded module that module alone, a name no module has
// none, and a list of two loaded modules and a missing name those two, in
// the registry's BTF id order whatever the list's order. It skips when the
// kernel has no module BTF or the process may not list BTF objects, which
// leaves the registry empty.
func TestLoadModuleBTFsAllowlist(t *testing.T) {
	all := loadAllowedModules(t, nil)
	if len(all) == 0 {
		t.Skip("no module BTF: the kernel has none or the process may not list BTF objects")
	}
	first, last := all[0], all[len(all)-1]

	tests := []struct {
		name  string
		allow []string
		want  []string
	}{
		{"empty", []string{}, []string{}},
		{"one", []string{first}, []string{first}},
		{"missing", []string{"gobpfgo_no_such_module"}, []string{}},
	}
	if len(all) > 1 {
		tests = append(tests, struct {
			name  string
			allow []string
			want  []string
		}{"several", []string{last, "gobpfgo_no_such_module", first}, []string{first, last}})
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := loadAllowedModules(t, tt.allow); !slices.Equal(got, tt.want) {
				t.Errorf("allowlist %#v loaded %v, want %v", tt.allow, got, tt.want)
			}
		})
	}
}
