// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build release

package rules_test

// releaseGate makes TestCatalogueComplete fail while a row of the release is
// pending: go test -tags release -run TestCatalogueComplete ./internal/scan/rules
const releaseGate = true
