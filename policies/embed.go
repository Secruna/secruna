// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policies

import "embed"

// Files contains the templates baseline.yaml, strict.yaml and unattended.yaml (guard-runtime
// §11.4), the add-on protected-branches.yaml, the manifest catalogue/catalogue.yaml and the
// earlier versions of the policies in catalogue/archive (policy-language D.2; in a
// subdirectory so that no tool reads them as current policies).
//
//go:embed baseline.yaml strict.yaml unattended.yaml protected-branches.yaml catalogue/catalogue.yaml catalogue/archive/*.yaml
var Files embed.FS
