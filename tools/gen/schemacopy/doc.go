// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Command schemacopy copies the first versions of the published JSON Schemas
// from the design copies under docs/schemas/ into schemas/, and
// from there into pkg/schema/schemas/, where pkg/schema embeds them (go:embed
// cannot reach a parent directory). The copies are byte for byte. Run it from
// the repository root:
//
//	go run ./tools/gen/schemacopy
//
// Exit codes: 0 copied, 2 refused or could not run.
//
// Design notes (private): tech-stack §3.1 (row schemas/) and §5 (schema
// embedding); scan-engine §13.8.
package main
