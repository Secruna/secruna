// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package structure

import "testing"

// The socket-free egress proof uses the real device client; production code and other test packages remain restricted.
func TestControlclientEgressTestBoundary(t *testing.T) {
	const egress = rootModule + "/tools/repo-checks/egress"
	for _, tc := range []struct {
		importer string
		allowed  bool
	}{
		{egress + " [" + egress + ".test]", true},
		{egress + "_test [" + egress + ".test]", true},
		{egress, false},
		{egress + "/nested", false},
		{rootModule + "/internal/guard/state [" + rootModule + "/internal/guard/state.test]", false},
	} {
		g := &graph{imports: map[string][]string{tc.importer: {rootModule + "/internal/controlclient"}}}
		if got := misimported(controlclientImporters())(g); (len(got) == 0) != tc.allowed {
			t.Errorf("%s: violations %v, allowed %v", tc.importer, got, tc.allowed)
		}
	}
}
