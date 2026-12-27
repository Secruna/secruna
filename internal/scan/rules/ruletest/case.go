// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ruletest

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/secruna/secruna/internal/scan/discover/gitindex"
	"github.com/secruna/secruna/internal/scan/rules"
)

// Limits of one case: bytes of a fixture file, files of a tree.
const (
	maxFixtureBytes = 1 << 20
	maxTreeFiles    = 1000
)

// dotPrefix is the fixture name of a leading dot: tree/dot-mcp.json is
// written as .mcp.json. Fixtures are not named like live agent configuration,
// so that no client loads them from the repository.
const dotPrefix = "dot-"

// caseConfig is case.yaml. Scope is the scan scope: repo (default) reads
// tree/, user reads home/ and managed/, all reads the three. Env are the
// environment variables the scan sees (scan:/environment); Container makes
// the scan see /.dockerenv, so the environment is container. Flags are the
// scan flags; only detect_versions and mcp_introspect are accepted, and ClientVersions
// (client_versions, under that flag only) fill client.version per client as
// --detect-versions would. ScanYAML (scan_yaml) is read only to refuse a case
// that sets it with a message naming the key: the runner does not apply it
// yet, and an override that is ignored would test something else. Any other unknown
// key is refused by the strict decoder. Rules are other rules whose findings it expects. TrustedHosts is
// trusted_hosts, ReadonlyServers is readonly_servers and TrustedMarketplaces
// is trusted_marketplaces of the scan configuration (each empty when absent),
// as is AcceptTagPinningFor (accept_tag_pinning_for).
// ExpectedNotAssessed are the not_assessed records the case expects, as
// "<rule>: <reason>" for a rule not run in a unit or "<rule> <path>: <reason>";
// any other record fails the case.
type caseConfig struct {
	Description         string            `yaml:"description"`
	DerivedFrom         string            `yaml:"derived_from"`
	Scope               string            `yaml:"scope"`
	OS                  string            `yaml:"os"`
	Env                 map[string]string `yaml:"env"`
	Container           bool              `yaml:"container"`
	Rules               []string          `yaml:"rules"`
	TrustedHosts        []string          `yaml:"trusted_hosts"`
	ReadonlyServers     []string          `yaml:"readonly_servers"`
	TrustedMarketplaces []string          `yaml:"trusted_marketplaces"`
	Flags               []string          `yaml:"flags"`
	ClientVersions      map[string]string `yaml:"client_versions"`
	ScanYAML            any               `yaml:"scan_yaml"`
	AcceptTagPinningFor []string          `yaml:"accept_tag_pinning_for"`
	ExpectedNotAssessed []string          `yaml:"expected_not_assessed"`
	// Feed is the known-bad feed payload of the case (secruna.feed/v1
	// members the detector reads); it makes feed an available input.
	Feed *rules.Feed `yaml:"feed"`
	// ConfigChanged are the --config-changed paths of the repository unit (SCN-710).
	ConfigChanged []string `yaml:"config_changed"`
}

// The trees of a case directory and the directories under the work
// directory that they are written to.
const (
	treeRepo    = "tree"
	treeHome    = "home"
	treeManaged = "managed"
	// treeIntrospect holds one recorded tools/list response per MCP server
	// of the case, introspect/<server>.json, in every scope and with or
	// without mcp_introspect: the flag decides whether the rules that need
	// it run, not whether the tools exist.
	treeIntrospect = "introspect"
)

// reads reports whether the scope of cfg reads the tree.
func (cfg caseConfig) reads(tree string) bool {
	switch tree {
	case treeRepo:
		return cfg.Scope != "user"
	case treeIntrospect:
		return true
	}
	return cfg.Scope == "user" || cfg.Scope == "all"
}

// ExpectsNotAssessed reports whether the case.yaml of c lists
// expected_not_assessed records. A case.yaml that cannot be read is an error.
func (c Case) ExpectsNotAssessed() (bool, error) {
	cfg, err := readCaseConfig(c.Dir)
	if err != nil {
		return false, err
	}
	return len(cfg.ExpectedNotAssessed) > 0, nil
}

// readFile reads a fixture file of at most maxFixtureBytes.
func readFile(name string) ([]byte, error) {
	if fi, err := os.Stat(name); err != nil || fi.Size() > maxFixtureBytes {
		return nil, cmp.Or(err, errors.New("larger than 1 MiB"))
	}
	return fs.ReadFile(os.DirFS(filepath.Dir(name)), filepath.Base(name))
}

// readCaseConfig reads the optional case.yaml of dir.
func readCaseConfig(dir string) (caseConfig, error) {
	var cfg caseConfig
	data, err := readFile(filepath.Join(dir, "case.yaml"))
	if errors.Is(err, fs.ErrNotExist) {
		return cfg, nil
	}
	if err != nil {
		return cfg, fmt.Errorf("case.yaml: %w", err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
		return cfg, fmt.Errorf("case.yaml: %w", err)
	}
	// Decode reads one document; the keys of another would be ignored.
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return cfg, errors.New("case.yaml: more than one YAML document")
	}
	switch {
	case slices.ContainsFunc(cfg.Flags, func(f string) bool { return f != "detect_versions" && f != "mcp_introspect" }):
		return cfg, errors.New("case.yaml: flags supports only detect_versions and mcp_introspect")
	case cfg.ClientVersions != nil && !slices.Contains(cfg.Flags, "detect_versions"):
		return cfg, errors.New("case.yaml: client_versions needs flags [detect_versions]")
	case cfg.ScanYAML != nil:
		return cfg, errors.New("case.yaml: scan_yaml is not supported by the runner yet; use trusted_hosts, readonly_servers or trusted_marketplaces")
	case !slices.Contains([]string{"", "repo", "user", "all"}, cfg.Scope):
		return cfg, errors.New("case.yaml: scope must be repo, user or all")
	case !slices.Contains([]string{"", "linux", "darwin", "windows"}, cfg.OS):
		return cfg, errors.New("case.yaml: os must be linux, darwin or windows")
	}
	return cfg, nil
}

// materialise writes the trees that the scope of cfg reads under work:
// tree/ to work/<unitDir> with .git and the index of tree.git-index.yaml,
// home/ to work/home, managed/ to work/managed, introspect/ to
// work/introspect; templates expanded and dot-renamed. A tree the scope does
// not read is refused, never ignored. It returns the expanded values.
func materialise(dir, seed, work string, cfg caseConfig) ([]string, error) {
	var values []string
	user := false
	for _, tree := range []string{treeRepo, treeHome, treeManaged, treeIntrospect} {
		src := filepath.Join(dir, tree)
		fi, err := os.Lstat(src)
		switch {
		case err == nil && !fi.IsDir():
			return nil, fmt.Errorf("%s is not a directory", tree)
		case err == nil && !cfg.reads(tree):
			return nil, fmt.Errorf("%s/ is not read in scope %s", tree, cmp.Or(cfg.Scope, "repo"))
		case errors.Is(err, fs.ErrNotExist) && tree == treeRepo && cfg.reads(tree):
			return nil, errors.New("case has no tree/ directory")
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			return nil, fmt.Errorf("cannot read %s/: %w", tree, err)
		}
		dst := filepath.Join(work, tree)
		if tree == treeRepo {
			dst = filepath.Join(work, unitDir)
		}
		vs, err := copyTree(src, dst, seed, tree)
		if err != nil {
			return nil, err
		}
		values, user = append(values, vs...), user || tree == treeHome || tree == treeManaged
	}
	if cfg.reads(treeHome) && !user {
		return nil, fmt.Errorf("scope %s needs home/ or managed/", cfg.Scope)
	}
	slices.Sort(values)
	values = slices.Compact(values)
	if !cfg.reads(treeRepo) {
		return values, nil
	}
	return values, writeGit(dir, filepath.Join(work, unitDir))
}

// copyTree writes the files of src (the case tree name) to dst, templates
// expanded and dot- renamed, and returns the expanded values.
func copyTree(src, dst, seed, name string) ([]string, error) {
	var values []string
	files := 0
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		if files++; files > maxTreeFiles || !d.Type().IsRegular() {
			return fmt.Errorf("%s/%s: not a regular file, or more than %d files", name, filepath.ToSlash(rel), maxTreeFiles)
		}
		data, err := readFile(p)
		if err == nil {
			var vs []string
			if data, vs, err = Expand(data, seed); err == nil {
				values = append(values, vs...)
				err = writeFile(filepath.Join(dst, undot(rel)), data)
			}
		}
		if err != nil {
			return fmt.Errorf("%s/%s: %w", name, filepath.ToSlash(rel), err)
		}
		return nil
	})
	return values, err
}

// writeGit writes root/.git/config and the index of tree.git-index.yaml.
func writeGit(dir, root string) error {
	git := filepath.Join(root, ".git")
	spec, err := readFile(filepath.Join(dir, "tree.git-index.yaml"))
	if errors.Is(err, fs.ErrNotExist) {
		return writeFile(filepath.Join(git, "config"), []byte("[core]\n\trepositoryformatversion = 0\n"))
	}
	var files gitindex.Files
	if err == nil {
		var s gitindex.Spec
		if s, err = gitindex.ParseSpec(spec); err == nil {
			files, err = gitindex.Synthesize(s)
		}
	}
	if err != nil {
		return fmt.Errorf("tree.git-index.yaml: %w", err)
	}
	return errors.Join(writeFile(filepath.Join(git, "config"), files.Config), writeFile(filepath.Join(git, "index"), files.Index))
}

func writeFile(name string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(name), 0o750); err != nil {
		return err
	}
	return os.WriteFile(name, data, 0o600)
}

// undot renames every leading dot- of a path segment to a dot.
func undot(rel string) string {
	segs := strings.Split(filepath.ToSlash(rel), "/")
	for i, s := range segs {
		if rest, ok := strings.CutPrefix(s, dotPrefix); ok && rest != "" {
			segs[i] = "." + rest
		}
	}
	return filepath.FromSlash(path.Join(segs...))
}
