// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package varwork is a fixture of TestInitOrder: package-level work without init().
package varwork

import "regexp"

var pattern = regexp.MustCompile(`^fixture$`)

// Matches uses the pattern compiled at initialisation.
func Matches(s string) bool { return pattern.MatchString(s) }
