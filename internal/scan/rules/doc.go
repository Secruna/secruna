// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package rules is responsible for the following (tech-stack, repository
// layout).
//
// Rule loading (YAML), Go detectors, rule metadata.
//
// Parse converts one rule file from YAML to JSON, validates it against
// secruna.rule/v1 through pkg/schema and decodes it into Rule; Catalogue loads
// the embedded built-in rules lazily. The package also holds the evaluator,
// its operators, the data lists and the Go detectors.
//
// Design notes (private): scan-engine §4;
// ADR 0011.
package rules
