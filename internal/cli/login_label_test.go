// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"regexp"
	"testing"
)

// TestHostLabelIsAValidDeviceLabel: the default label offered at enrolment is accepted by the device record for any
// host name, including the long names of hosted macOS runners.
func TestHostLabelIsAValidDeviceLabel(t *testing.T) {
	valid := regexp.MustCompile(`^[A-Za-z0-9 ._-]{1,64}$`)
	for name, want := range map[string]string{
		"build-laptop": "build-laptop",
		"sjc22-be105-c3d710ae-46d9-45cc-a80f-e6d029d8419b-7E2070FB40BD.local": "sjc22-be105-c3d710ae-46d9-45cc-a80f-e6d029d8419b-7E2070FB40BD.lo",
		"café+mac": "caf--mac",
	} {
		got := hostLabel(name)
		if got != want || !valid.MatchString(got) {
			t.Errorf("hostLabel(%q) = %q, want %q (valid device label)", name, got, want)
		}
	}
}
