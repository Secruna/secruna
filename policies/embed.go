// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policies

import "embed"

// Files contains baseline.yaml, strict.yaml and unattended.yaml at its root (guard-runtime §11.4).
//
//go:embed baseline.yaml strict.yaml unattended.yaml
var Files embed.FS
