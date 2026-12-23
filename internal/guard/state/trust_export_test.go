// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package state

// ParseTrustFile exposes parseTrustFile to the external tests.
func ParseTrustFile(data []byte) (TrustFile, error) { return parseTrustFile(data) }
