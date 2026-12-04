// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package rules embeds the built-in Scan rule files rules/SCN-nnn.yaml
// (secruna.rule/v1) into the binary. It holds no logic: internal/scan/rules
// converts, validates and decodes them.
//
// Design notes (private): scan-engine §4.2; ADR 0011.
package rules
