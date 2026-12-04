// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package boundary is the repository-boundary check (ADR 0030): this
// repository builds, tests and releases without the private platform
// repository, so nothing in it may name that repository, its Go module or a
// path of the platform tree.
//
// It reads every file that git lists (tracked, and untracked but not ignored)
// in four classes:
//   - go.mod and go.work files: no reference to the platform module
//     (github.com/secruna/platform, Secruna/platform) or to the former
//     github.com/secruna/secruna/ee module, and no path under ee/, web/ or
//     deploy/ (a replace or use directive);
//   - Go source: the module references always; the paths
//     only in non-test files outside testdata, because tests use paths such as web/package.json
//     as sample input of the scanner;
//   - scripts and integration source outside testdata: module references and paths;
//   - the Makefile, .goreleaser.yaml and the workflows under .github/workflows:
//     the module references and the paths.
//
// Only boundary.go, boundary_test.go and doc.go in this package are exempt:
// they hold the patterns, their documentation and planted violations. Exit codes: 0 clean, 1 a violation, 2 the
// files could not be listed or read, 3 the output failed.
package boundary
