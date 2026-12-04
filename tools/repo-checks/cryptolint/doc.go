// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package cryptolint checks the typed comparison rule of SEC-6 (design notes, private: security-requirements): a value of
// pkg/sign.Token, pkg/sign.Nonce or pkg/sign.MAC is compared only in constant time (hmac.Equal,
// subtle.ConstantTimeCompare or the Equal method of the type). It reports == and != on such a value (also after a
// conversion, as in string(token) == want) and a call of bytes.Equal, bytes.Compare or reflect.DeepEqual with such
// an argument. Comparisons with nil are allowed. Test files are not checked.
//
// Import rules use the closed depguard allow-list in .golangci.yaml, and reject math/rand outside test files.
// The analyser checks every release platform, including packages excluded from the host build.
// Directory reads in the test process invalidate cached gate results when source files or packages are added.
//
// The check loads the packages with go list -export and type-checks each one from source; a package that does not
// load or does not type-check fails the check, so a tree it cannot read is never reported clean.
package cryptolint
