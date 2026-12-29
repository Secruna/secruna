// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// files returns the file names of the schemas that pkg/schema embeds, sorted. A
// test keeps the list equal to the embedded names.
func files() []string {
	return []string{
		"action-v1.schema.json",
		"applied-v1.schema.json",
		"audit-export-v1.schema.json",
		"audit-v1.schema.json",
		"baseline-v1.schema.json",
		"bundle-v1.schema.json",
		"classify-table-v1.schema.json",
		"compile-report-v1.schema.json",
		"decision-v1.schema.json",
		"event-v1.schema.json",
		"evidence-manifest-v1.schema.json",
		"feed-v1.schema.json",
		"framework-v1.schema.json",
		"guard-status-v1.schema.json",
		"keyset-v1.schema.json",
		"licence-v1.schema.json",
		"lock-v1.schema.json",
		"managed-config-v1.schema.json",
		"membership-v1.schema.json",
		"policy-v1.schema.json",
		"pr-base-v1.schema.json",
		"rule-v1.schema.json",
		"scan-config-v1.schema.json",
		"scan-v1.schema.json",
		"siem-event-v1.schema.json",
		"trust-v1.schema.json",
	}
}

// The directories, relative to the repository root.
const (
	designDir    = "docs/schemas"
	publishedDir = "schemas"
	embedDir     = "pkg/schema/schemas"
)

// maxSchemaSize bounds one copied file.
const maxSchemaSize = 1 << 20

func main() {
	os.Exit(run(".", os.Stdout, os.Stderr))
}

// run copies every file of files from designDir to publishedDir and
// embedDir below root.
func run(root string, stdout, stderr io.Writer) int {
	for _, name := range files() {
		data, err := readBounded(filepath.Join(root, designDir, name))
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "schemacopy: %v\n", err)

			return 2
		}

		for _, dir := range []string{publishedDir, embedDir} {
			if err := os.WriteFile(filepath.Join(root, dir, name), data, 0o644); err != nil { //nolint:gosec // G306: published, non-secret schema files are world-readable by design
				_, _ = fmt.Fprintf(stderr, "schemacopy: %v\n", err)

				return 2
			}
		}
	}

	_, _ = fmt.Fprintf(stdout, "schemacopy: %d schemas copied to %s and %s\n", len(files()), publishedDir, embedDir)

	return 0
}

func readBounded(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the path is built from a fixed list below the repository root
	if err != nil {
		return nil, fmt.Errorf("open: %w", err)
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, maxSchemaSize+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}

	if len(data) > maxSchemaSize {
		return nil, fmt.Errorf("%s: larger than %d bytes", path, maxSchemaSize)
	}

	return data, nil
}
