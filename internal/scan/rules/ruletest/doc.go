// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package ruletest is the harness of the co-located rule tests
// (rules/SCN-nnn.tests/): case listing and counts (NFR-1.2), deterministic
// {{secret:<pattern>:<n>}} expansion, index synthesis, and the scan of one
// case against its expected.json. Besides the rule tests, secruna rules test
// runs the cases of custom rules with it (VerifyCustom), so the package is
// part of the secruna binary.
//
// Design notes (private): scan-engine §4.14, §13.1 rules 1 to 3.
package ruletest
