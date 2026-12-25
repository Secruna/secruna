// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/secruna/secruna/tools/gen/bombs"
)

// bombYAMLDir holds the committed YAML bombs, relative to the repository root.
const bombYAMLDir = "testdata/fixtures/parse-bombs/yaml"

// The not_assessed reasons that a bomb and an unreadable git index leave.
const (
	reasonUnparsed   = "input_unparsed"
	reasonGitUnknown = "git_state_unknown"
)

// bombTree is a repository of parser bombs (SEC-12, scan-engine.md §13.4).
type bombTree struct {
	reported []string // the files that must leave a diagnostic and a not_assessed record, sorted
	files    int      // the files that a complete scan examines
}

// writeBombs writes the parser bombs into dir, each at a location that a
// repository scan reads: the generated ones as client configuration, the YAML
// ones of yamlDir as workflows. CODEOWNERS (one line of 1 MiB) is examined but
// leaves no diagnostic, and the git index claims 2^31 entries.
func writeBombs(dir, yamlDir string) (bombTree, error) {
	content := map[string][]byte{}
	for file, name := range map[string]string{
		".mcp.json":             bombs.JSONNesting,
		".codex/config.toml":    bombs.TOMLNesting,
		".claude/settings.json": bombs.FileTooLarge,
		".cursor/mcp.json":      bombs.InvalidUTF8,
	} {
		b, err := bombs.Generate(name)
		if err != nil {
			return bombTree{}, err
		}
		content[file] = b
	}

	entries, err := os.ReadDir(yamlDir)
	if err != nil {
		return bombTree{}, errors.New("the YAML bombs cannot be read")
	}
	yamls := 0
	for _, e := range entries {
		name, ok := strings.CutSuffix(e.Name(), ".yaml")
		if !ok {
			continue
		}
		b, err := os.ReadFile(filepath.Join(yamlDir, e.Name()))
		if err != nil {
			return bombTree{}, errors.New("a YAML bomb cannot be read")
		}
		content[path.Join(".github/workflows", name+".yml")] = b
		yamls++
	}
	if yamls == 0 {
		return bombTree{}, errors.New("no YAML bomb in the fixture directory")
	}

	var tree bombTree
	for file := range content {
		tree.reported = append(tree.reported, file)
	}
	slices.Sort(tree.reported)
	tree.files = len(tree.reported) + 1

	content[".git/HEAD"] = []byte("ref: refs/heads/main\n")
	for file, name := range map[string]string{"CODEOWNERS": bombs.SingleLine, ".git/index": bombs.GitIndex} {
		if content[file], err = bombs.Generate(name); err != nil {
			return bombTree{}, err
		}
	}
	for file, b := range content {
		name := filepath.Join(dir, filepath.FromSlash(file))
		if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
			return bombTree{}, errors.New("the bomb tree cannot be written")
		}
		if err := os.WriteFile(name, b, 0o600); err != nil {
			return bombTree{}, errors.New("the bomb tree cannot be written")
		}
	}
	return tree, nil
}

// checkBombReport accepts the report of a scan of tree only when checkReport
// does and every bomb left its diagnostic and its not_assessed record: a scan
// that is small because it dropped a bomb is not the measured case.
func checkBombReport(data []byte, rulesCount int, tree bombTree) error {
	if err := checkReport(data, rulesCount, tree.files); err != nil {
		return err
	}
	type record struct {
		Path   string `json:"path"`
		Reason string `json:"reason"`
	}
	var r struct {
		Diagnostics []record `json:"diagnostics"`
		NotAssessed []record `json:"not_assessed"`
	}
	if err := json.Unmarshal(data, &r); err != nil {
		return errors.New("the diagnostics of the scan report cannot be read")
	}
	for _, file := range tree.reported {
		if !slices.ContainsFunc(r.Diagnostics, func(d record) bool { return d.Path == file }) {
			return fmt.Errorf("the bomb %s left no diagnostic", file)
		}
		if !slices.Contains(r.NotAssessed, record{Path: file, Reason: reasonUnparsed}) {
			return fmt.Errorf("the bomb %s is not reported as not assessed", file)
		}
	}
	if !slices.ContainsFunc(r.NotAssessed, func(n record) bool { return n.Reason == reasonGitUnknown }) {
		return errors.New("the git state is not reported as unknown")
	}
	return nil
}
