// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cryptolint

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Keep the release targets in sync with Makefile's PLATFORMS (tested below).
func releasePlatforms() []string {
	return []string{"darwin/arm64", "darwin/amd64", "linux/amd64", "linux/arm64", "windows/amd64"}
}

// observeTree enumerates source directories in this process, before go list runs.
// go test records these directory reads as cache inputs; new files and packages,
// then invalidate its result cache. Match go list's pruning, which also leaves
// out a directory with its own go.mod. It returns the non-test Go files.
func observeTree(root string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := entry.Name()
		hidden := strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_")
		if !entry.IsDir() {
			if strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go") && !hidden {
				files = append(files, path)
			}
			return nil
		}
		if path == root {
			return nil
		}
		if hidden || name == "testdata" || name == "vendor" {
			return filepath.SkipDir
		}
		if _, err := os.Stat(filepath.Join(path, "go.mod")); err == nil {
			return filepath.SkipDir
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("enumerate source directories: %w", err)
	}
	return files, nil
}

// readPolicy consumes only the closed SEC-6 import list, not arbitrary depguard
// syntax. Missing or unsupported policy is an error, never an empty allow-all.
func readPolicy(root string) ([]string, error) {
	data, err := os.ReadFile(filepath.Join(root, ".golangci.yaml"))
	if err != nil {
		return nil, fmt.Errorf("read import policy: %w", err)
	}
	var config struct {
		Linters struct {
			Settings struct {
				Depguard struct {
					Rules map[string]struct {
						Mode  string `yaml:"list-mode"`
						Allow []string
					}
				}
			}
		}
	}
	if err := yaml.Unmarshal(data, &config); err != nil {
		return nil, fmt.Errorf("parse import policy: %w", err)
	}
	rule := config.Linters.Settings.Depguard.Rules["sec6-crypto-only-pinned"]
	if rule.Mode != "strict" || !slices.Contains(rule.Allow, "$gostd") {
		return nil, errors.New("SEC-6 requires a strict import allow-list with $gostd")
	}
	for _, path := range rule.Allow {
		if path != "$gostd" && path != "go/" && (!strings.Contains(path, ".") || strings.ContainsAny(path, "*!\\") || (!strings.HasSuffix(path, "$") && !strings.HasSuffix(path, "/"))) {
			return nil, errors.New("unsupported SEC-6 import allow-list entry")
		}
	}
	return rule.Allow, nil
}

func allowedImport(path string, policy []string, standards map[string]bool) bool {
	for _, entry := range policy {
		if entry == "$gostd" && standards[path] || strings.HasSuffix(entry, "$") && path == strings.TrimSuffix(entry, "$") || strings.HasSuffix(entry, "/") && strings.HasPrefix(path, entry) {
			return true
		}
	}
	return false
}
