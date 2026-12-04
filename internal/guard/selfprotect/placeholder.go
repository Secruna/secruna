// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfprotect

// Component is the path of this package below its module root. The bootstrap
// smoke test compares it with the import path, so that a package which is
// moved or copied without being updated fails its test.
const Component = "internal/guard/selfprotect"

// placeholder anchors the smoke test to this package. It is deleted, together
// with this file, by the first task that implements the package.
type placeholder struct{}
