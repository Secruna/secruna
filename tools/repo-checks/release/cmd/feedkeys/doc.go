// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Command feedkeys runs the release gate "feed keys" of package release over the feed key set that a build
// without the tag testkeys embeds: "go run ./tools/repo-checks/release/cmd/feedkeys -date YYYY-MM-DD"
// (ADR 0022 decision 5, SEC-18).
package main
