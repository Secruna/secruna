// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package cryptolint checks the typed comparison rule of SEC-6 (design notes, private: security-requirements): a value of
// pkg/sign.Token, pkg/sign.Nonce or pkg/sign.MAC is compared only in constant time, with the Equal method of the
// type, which never matches an absent value. hmac.Equal and subtle.ConstantTimeCompare are accepted too, but they
// match two empty values, so their caller rejects an absent value first; the check does not verify that. It reports
// == and != on such a value (also after a conversion, as in string(token) == want) and a call of bytes.Equal,
// bytes.Compare or reflect.DeepEqual with such an argument. Comparisons with nil are allowed. Test files are not
// checked. The check is not a golangci-lint linter: the test TestRepositoryComparesSecretsInConstantTime runs it.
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
