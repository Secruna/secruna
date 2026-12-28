// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package cryptolint checks the typed comparison rule of SEC-6 (design notes, private: security-requirements): a value of
// pkg/sign.Token, pkg/sign.Nonce or pkg/sign.MAC is compared only in constant time, with the Equal method of the
// type, which never matches an absent value. hmac.Equal and subtle.ConstantTimeCompare are accepted too, but they
// match two empty values, so their caller rejects an absent value first; the check does not verify that. It reports
// ==, != and switch on such a value and a call of a comparing library function (bytes.Equal, slices.Equal,
// strings.Compare and the others of variableTime) with such an argument. Comparisons with nil are allowed. Test files
// are not checked. The check is not a golangci-lint linter: the test TestRepositoryComparesSecretsInConstantTime runs it.
//
// The check follows a value through conversions, slices, concatenations, local variables, function values and the
// parameters of the functions and methods of the module, so a helper that compares its []byte parameter is a finding
// where a protected value is passed to it. It does not follow a value through a function result (also append and
// bytes.Clone), a struct field, a map, a method receiver, a call through an interface, a function passed as an
// argument, a package variable of another package, or into a dependency. It does not report <, a comparison of single
// bytes, or a map lookup.
//
// Import rules use the closed depguard allow-list in .golangci.yaml, and reject math/rand outside test files.
// The analyser checks every release platform, including packages excluded from the host build.
// Directory reads in the test process invalidate cached gate results when source files or packages are added.
//
// The check loads the packages for each release platform (with CGO_ENABLED=0) with go list -export and type-checks
// each one from source; a package that does not load, parse or type-check is a finding, and the other packages are
// still checked. golangci-lint, in contrast, reports only the load error when one package does not load.
//
// A file that no release platform builds (another GOOS, a custom build tag, the constraint ignore, or a cgo file) has
// no type information here: only its imports are checked, and a comparison in it is not. The import "C" is a finding.
package cryptolint
