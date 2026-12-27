// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package event

import (
	"path/filepath"
	"runtime"
	"strings"
)

// PathForm returns path in the form the hashed part of a record carries (guard-runtime §8.4,
// "path form"): relative to repoRoot when it is inside the repository (the root itself is "."),
// "~" or "~/<rest>" when it is under home, and otherwise unchanged. An empty repoRoot or home is
// not used; a relative or empty path is returned as it is. Relative results use "/".
//
// On macOS and Windows letter case does not count, as in the normalised paths of pkg/action,
// which are lower-case there while home is not. A directory of a case-sensitive volume whose
// name differs from home or repoRoot in letter case only is therefore taken for it.
func PathForm(home, repoRoot, path string) string {
	return pathForm(runtime.GOOS == "darwin" || runtime.GOOS == "windows", home, repoRoot, path)
}

// pathForm is PathForm with letter case ignored or respected (on Windows it never counts).
func pathForm(ignoreCase bool, home, repoRoot, path string) string {
	if path == "" || !filepath.IsAbs(path) {
		return path
	}

	if rel, ok := within(ignoreCase, repoRoot, path); ok {
		return rel
	}

	if rel, ok := within(ignoreCase, home, path); ok {
		if rel == "." {
			return "~"
		}

		return "~/" + rel
	}

	return path
}

// within returns path relative to root, with "/" separators, when root is absolute and path is
// root or below it. The part of path below root keeps its spelling.
func within(ignoreCase bool, root, path string) (string, bool) {
	if root == "" || !filepath.IsAbs(root) {
		return "", false
	}

	root, path = filepath.Clean(root), filepath.Clean(path)
	if ignoreCase {
		path = respell(root, path)
	}

	rel, err := filepath.Rel(root, path)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", false
	}

	return filepath.ToSlash(rel), true
}

// respell returns the clean path with its leading elements spelled as in the clean root, when
// path is root or below it but for letter case, and otherwise path. It works on elements,
// because the lower case of a string can have another length.
func respell(root, path string) string {
	const sep = string(filepath.Separator)

	base := strings.TrimSuffix(root, sep)

	low, lowBase := strings.ToLower(path), strings.ToLower(base)
	if low != lowBase && !strings.HasPrefix(low, lowBase+sep) {
		return path
	}

	elems, spelled := strings.Split(path, sep), strings.Split(base, sep)
	copy(elems, spelled)

	return strings.Join(elems, sep)
}
