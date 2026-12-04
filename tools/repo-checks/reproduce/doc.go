// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package reproduce is the reproducibility check of a release: it hashes the five unsigned binaries of a
// GoReleaser build into checksums-unsigned.txt, compares two such lists target by target, and asserts in
// release.yml that no signing or publishing job starts before the job rebuild has compared a second build on
// another host architecture. The command cmd/reproduce runs it for `make release-sums`, `make reproduce`,
// the rebuild job and `make workflows`.
//
// Design: design notes, private: sdl §5.1 and §5.3; ADR 0015; requirements NFR-0.6 and SEC-129.
package reproduce
