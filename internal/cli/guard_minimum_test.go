// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/policy/bundle"
)

func TestGuardMinimumStatus(t *testing.T) {
	m := &bundle.Membership{}
	m.Settings.MinGuardVersion = "0.3.0"
	if got := guardMinimumStatus("0.2.0", m); !strings.Contains(got, "below the organisation's minimum") {
		t.Fatal(got)
	}
	if got := guardMinimumStatus("0.3.0", m); got != "" {
		t.Fatal(got)
	}
	if got := guardMinimumStatus("0.2.0", nil); got != "" {
		t.Fatal(got)
	}
}
