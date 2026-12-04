// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package platformgate is the platform gate G28 of the workflow platforms.yml
// and the runner-placement rule of the workflows check.
//
// The gate reads the changed files of a pull request (the answer of the GitHub
// API, saved by the workflow), the labels, the repository variable
// PLATFORMS_ON_EVERY_PR and the results of the macOS and Windows jobs of the
// same run. It fails when a path of the list platform_paths of
// .github/workflow-policy.yaml changed without the label platform-matrix, and,
// when the label is present or the variable is set, unless both jobs passed.
// What it cannot read is not a pass.
//
// Design: ADR 0026 item 6; gate G28 (design notes, private).
package platformgate
