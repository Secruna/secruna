// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package guard

import _ "embed" // limits.txt

//go:generate cp limits.txt ../../docs/public/guard-limits.md

// limits is limits.txt: the stated limits of guard-runtime §19, verbatim, under the marker
// that tells the claims check the text is a quoted statement of limits (claims-register).
//
//go:embed limits.txt
var limits string

// Limits returns the stated-limits text of Guard (SEC-2), byte for byte as in limits.txt.
func Limits() string { return limits }
