// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package deps holds the dependency gates (ADR 0010, NFR-0.6, SEC-128): lock
// drift, install scripts, the 7-day cooling-off period (waived by the label
// "vulnerability-fix") of the modules that go.mod builds with, replace targets
// included, and of the packages of integrations/azure-devops/pnpm-lock.yaml
// (the one pnpm project of the repository), the licence allow-list and
// THIRD_PARTY_NOTICES. The pnpm setting minimumReleaseAge is checked to stay
// in place, but the gate does not rely on it: a frozen install resolves
// nothing. Reachable vulnerabilities (SEC-67) are gate G8 of "make vuln", not
// this package.
package deps
