// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package event

import (
	"path/filepath"
	"strings"
)

// PathForm returns path in the form the hashed part of a record carries (guard-runtime §8.4,
// "path form"): relative to repoRoot when it is inside the repository (the root itself is "."),
// "~" or "~/<rest>" when it is under home, and otherwise unchanged. An empty repoRoot or home is
// not used; a relative or empty path is returned as it is. Relative results use "/".
func PathForm(home, repoRoot, path string) string {
	if path == "" || !filepath.IsAbs(path) {
		return path
	}

	if rel, ok := within(repoRoot, path); ok {
		return rel
	}

	if rel, ok := within(home, path); ok {
		if rel == "." {
			return "~"
		}

		return "~/" + rel
	}

	return path
}

// within returns path relative to root, with "/" separators, when root is absolute and path is
// root or below it.
func within(root, path string) (string, bool) {
	if root == "" || !filepath.IsAbs(root) {
		return "", false
	}

	rel, err := filepath.Rel(filepath.Clean(root), filepath.Clean(path))
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", false
	}

	return filepath.ToSlash(rel), true
}
