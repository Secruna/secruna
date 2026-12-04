// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package headers_test

import (
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/headers"
)

func TestExpectedIsApacheForEverySource(t *testing.T) {
	t.Parallel()

	for _, name := range []string{
		"pkg/canon/canon.go",
		"cmd/secruna/main.go",
		"tools/repo-checks/main.go",
		"integrations/npm/bin/secruna.js",
		"integrations/azure-devops/index.js",
		".githooks/pre-push",
		"tools/repo-checks/bench/run.sh",
	} {
		got, ok := headers.Expected(name)
		if !ok || got != headers.OpenSource {
			t.Errorf("Expected(%q) = %q, %v; want %q, true", name, got, ok, headers.OpenSource)
		}
	}
}

func TestExpectedSkipsFilesThatNeedNoHeader(t *testing.T) {
	t.Parallel()

	for _, name := range []string{
		"README.md",
		"go.mod",
		"integrations/npm/package.json",
		"testdata/fixtures/a/settings.js",
		"internal/scan/parse/testdata/x.go",
		"internal/api/gen/server.gen.go",
		".github/workflows/ci.yml",
	} {
		if id, ok := headers.Expected(name); ok {
			t.Errorf("Expected(%q) = %q, true; want no header required", name, id)
		}
	}
}

func TestIdentifier(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		content string
		want    string
	}{
		"go file":                 {"// Copyright 2026 Example\n// SPDX-License-Identifier: Apache-2.0\n\npackage x\n", "Apache-2.0"},
		"after a build tag":       {"//go:build tools\n\n// Copyright\n// SPDX-License-Identifier: Apache-2.0\n", "Apache-2.0"},
		"after a shebang":         {"#!/bin/sh\n# Copyright\n# SPDX-License-Identifier: Apache-2.0\n", "Apache-2.0"},
		"block comment":           {"/* SPDX-License-Identifier: LicenseRef-Secruna-Commercial */\n", "LicenseRef-Secruna-Commercial"},
		"missing":                 {"package x\n", ""},
		"too far from the top":    {strings.Repeat("\n", 20) + "// SPDX-License-Identifier: Apache-2.0\n", ""},
		"empty file":              {"", ""},
		"identifier without text": {"// SPDX-License-Identifier:\n", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, err := headers.Identifier(strings.NewReader(tc.content))
			if err != nil {
				t.Fatalf("Identifier: %v", err)
			}

			if got != tc.want {
				t.Fatalf("Identifier = %q, want %q", got, tc.want)
			}
		})
	}
}
