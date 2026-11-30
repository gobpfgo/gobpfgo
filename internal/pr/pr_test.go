// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

package pr

import (
	"fmt"
	"slices"
	"testing"
)

// TestWarn checks that Warn does nothing before SetWarn and afterwards
// hands its format and arguments to the function SetWarn set.
func TestWarn(t *testing.T) {
	Warn("dropped %d\n", 1)

	var got []string
	SetWarn(func(format string, args ...any) { got = append(got, fmt.Sprintf(format, args...)) })
	Warn("kept %d\n", 2)

	if want := []string{"kept 2\n"}; !slices.Equal(got, want) {
		t.Errorf("Warn printed %q, want %q", got, want)
	}
}
