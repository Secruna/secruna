// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package report is responsible for the following (tech-stack, repository
// layout).
//
// Renderers: text, Markdown, JSON, PDF data, upload projection.
//
// Assemble builds the result secruna.scan/v1 from what a scan produced, in
// the fixed order of scan-engine §5.7; Finish adds the facts of the run or,
// for a deterministic run, removes those of the host; Merge joins several
// results. The renderers (RenderJSON, RenderMarkdown, RenderTable,
// RenderHTML, RenderCodeQuality, RenderJUnit, PDFData) return bytes and write
// nothing. SafeWriter writes them: it scans the bytes for secrets first and
// replaces a file atomically. SARIF is rendered by internal/scan/sarif.
//
// EmitPolicy builds the starter Guard policy and UploadProjection the part of
// a result that an upload may carry.
//
// Design notes (private): scan-engine §5.2, §5.7, §6, §9 and §10.5.
package report
