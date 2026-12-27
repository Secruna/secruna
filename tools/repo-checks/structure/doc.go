// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package structure checks the structure rules of the Go module of this repository, loaded with GOWORK=off on the
// host and the three supported platforms (NFR-0.15).
//
// R1 (ADR 0010, ADR 0030) is a text rule: no Go file of the tree, tests included, and no go.mod or go.work references
// the platform repository, which holds the private code (Control) since the split of the repository, or the module
// path that code had while it lived in this tree. The patterns and the exemption are those of the boundary check
// (tools/repo-checks/boundary). R3, R4 (NFR-3.2) and R5 (NFR-1.4) are import-graph rules: pkg/* imports no
// internal/*, net/http, os/exec or database/sql, nor directly a third-party module that pkg-thirdparty.txt does not
// list; the Guard hook reaches a network package only through internal/controlclient; internal/scan/* reaches one
// only through github, introspect or feed. The importer tables of R4 and R5 in this package are the source of those
// two rules; they were the column "Imported by" of the package table of the design notes, which are kept outside
// this repository. The rule ids R2 and R6 to R9 and R11 checked the former ee module and are retired. SEC-36 is an
// import-graph rule as well: the non-test code of the hook reaches no os/exec, so exec.LookPath and a start by a
// relative name are out of its reach; it starts secruna sync with os.StartProcess by an absolute path, and its call
// graph half (starts.go) finds a process start named anywhere else in the hook or a package of the tree it reaches.
//
// R10: the generated set of the Makefile target generated (G17, ADR 0018) is unchanged after make gen runs in a
// copy of the work tree outside it. SEC-7 (ADR 0012, ADR 0022): the key sets that a release build embeds
// under pkg/sign list no key whose key id carries the marker "test", and neither the non-test code under pkg/sign nor
// a package of the module that it reaches imports os or syscall, the packages that read the environment; the
// standard library and third-party modules are not followed. SEC-19: scan output has one write path,
// so no non-test file under internal/scan/report or internal/scan/sarif writes to a standard stream or a file except
// SafeWriter in internal/scan/report/safewriter.go, which scans the bytes for secrets first, and writeAtomic in
// json.go, the file write that only SafeWriter uses. No non-test file of the tree may use report.WriteJSON, which
// writes through SafeWriter and is for tests.
package structure
