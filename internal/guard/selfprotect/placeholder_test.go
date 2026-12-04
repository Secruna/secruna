// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfprotect

import (
	"reflect"
	"testing"
)

// TestPlaceholderSitsAtItsDocumentedPath fails when the package is not at the
// path that tech-stack §3 gives it.
func TestPlaceholderSitsAtItsDocumentedPath(t *testing.T) {
	t.Parallel()

	const module = "github.com/secruna/secruna"

	got := reflect.TypeOf(placeholder{}).PkgPath()
	if want := module + "/" + Component; got != want {
		t.Fatalf("import path = %q, want %q", got, want)
	}
}
