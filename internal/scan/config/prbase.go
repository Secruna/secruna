// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/pkg/schema"
)

const (
	prManifestPath = ".secruna-pr-base"
	prRulesPath    = ".secruna/rules"
	prMaxRules     = 200
)

// PRBase holds the validated base snapshot for ADR 0028 level 1 / §10.6.
// A nil Config or Baseline means absent at base. Custom rules are compared
// only until the Scan v0.2 custom-rule engine exists (§4.13).
type PRBase struct {
	Config, Baseline []byte
	files            map[string][]byte
}

type prManifest struct {
	Baseline string `json:"baseline"`
	Files    []struct {
		Path    string `json:"path"`
		Present bool   `json:"present"`
	} `json:"files"`
}

// LoadPRBase validates the manifest and complete base inventory, then reads
// bounded copies through os.Root (§2.5). No later consumer reopens a copy.
func LoadPRBase(ctx context.Context, dir string) (*PRBase, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, invalid("pr-base directory cannot be opened")
	}
	defer func() { _ = root.Close() }()
	raw, err := prRead(ctx, root, prManifestPath)
	if err != nil {
		return nil, invalid("pr-base manifest is unreadable, nonregular or oversized")
	}
	if raw == nil {
		return nil, invalid("pr-base manifest is missing")
	}
	m, err := parsePRManifest(ctx, raw)
	if err != nil {
		return nil, err
	}
	out := &PRBase{files: map[string][]byte{}}
	if m.Baseline != "" && (!prRelative(m.Baseline) || m.Baseline == prManifestPath) {
		return nil, invalid("pr-base baseline path is unsafe")
	}
	if len(m.Files) > prMaxRules+2 {
		return nil, invalid("pr-base inventory exceeds the file limit")
	}
	for _, entry := range m.Files {
		name := entry.Path
		if !prRelative(name) {
			return nil, invalid("pr-base path is unsafe")
		}
		if name != RepoConfigPath && name != m.Baseline && !strings.HasPrefix(name, prRulesPath+"/") {
			return nil, invalid("pr-base path is outside the watched set")
		}
		if _, ok := out.files[name]; ok {
			return nil, invalid("pr-base inventory contains a duplicate path")
		}
		data, err := prRead(ctx, root, name)
		if err != nil {
			return nil, invalid("pr-base listed copy is unreadable, nonregular or oversized")
		}
		if entry.Present && data == nil {
			return nil, invalid("pr-base listed file is absent from the directory")
		}
		if !entry.Present && data != nil {
			return nil, invalid("pr-base absent entry has a file in the directory")
		}
		out.files[name] = data
	}
	if _, ok := out.files[RepoConfigPath]; !ok {
		return nil, invalid("pr-base inventory lacks the configuration entry")
	}
	if m.Baseline != "" {
		var ok bool
		out.Baseline, ok = out.files[m.Baseline]
		if !ok {
			return nil, invalid("pr-base inventory lacks the selected baseline entry")
		}
	}
	names, err := prRuleFiles(ctx, root)
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		if _, ok := out.files[name]; !ok {
			return nil, invalid("pr-base rule inventory is incomplete")
		}
	}
	out.Config = out.files[RepoConfigPath]
	return out, nil
}

func parsePRManifest(ctx context.Context, raw []byte) (prManifest, error) {
	ctx, cancel := parse.WithParseBudget(ctx)
	defer cancel()
	_, diags := parse.JSONC(ctx, parse.Input{Path: prManifestPath, Data: raw, MaxFileBytes: maxConfigBytes})
	if len(diags) > 0 {
		return prManifest{}, invalid("pr-base manifest is not valid bounded JSON")
	}
	if err := schema.Validate(schema.PRBaseV1, raw); err != nil {
		return prManifest{}, invalid("pr-base manifest does not match secruna.pr-base/v1")
	}
	var m prManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return m, invalid("pr-base manifest cannot be decoded")
	}
	return m, nil
}

// Changed compares the union of watched head and base paths in byte order.
// Head contents never become configuration, suppression or baseline input.
func (b *PRBase) Changed(ctx context.Context, head string) ([]string, error) {
	root, err := os.OpenRoot(head)
	if err != nil {
		return nil, invalid("pr-base head directory cannot be opened")
	}
	defer func() { _ = root.Close() }()
	names, err := prRuleFiles(ctx, root)
	if err != nil {
		return nil, err
	}
	for name := range b.files {
		names = append(names, name)
	}
	slices.Sort(names)
	names = slices.Compact(names)
	var changed []string
	for _, name := range names {
		headData, err := prRead(ctx, root, name)
		if err != nil {
			return nil, invalid("pr-base head copy is unreadable, nonregular or oversized")
		}
		baseData := b.files[name]
		if (headData == nil) != (baseData == nil) || !bytes.Equal(headData, baseData) {
			changed = append(changed, name)
		}
	}
	return changed, nil
}

// prRelative accepts a clean relative slash path. Control, format (bidi,
// zero-width, tag) and line or paragraph separator characters are refused:
// a head rule file name reaches reports as an SCN-710 path.
func prRelative(name string) bool {
	return name != "" && name != "." && len(name) <= 1024 && utf8.ValidString(name) && path.Clean(name) == name &&
		!strings.HasPrefix(name, "/") && !strings.ContainsAny(name, "\\:") && name != ".." && !strings.HasPrefix(name, "../") &&
		!strings.ContainsFunc(name, unsafeRune)
}

func unsafeRune(r rune) bool { return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) }

func prRead(ctx context.Context, root *os.Root, name string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	limit := int64(4 << 20) // baseline parser's tighter limit; below §2.5's 5 MiB.
	if name == RepoConfigPath || name == prManifestPath {
		limit = maxConfigBytes
	} else if strings.HasPrefix(name, prRulesPath+"/") {
		limit = 64 << 10
	}
	_, err := root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	info, err := root.Stat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, invalid("pr-base file is nonregular or oversized")
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err = f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, invalid("pr-base file is not regular")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, invalid("pr-base file cannot be read within its limit")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return data, nil
}

func prRuleFiles(ctx context.Context, root *os.Root) ([]string, error) {
	var names []string
	visited := 0
	err := fs.WalkDir(root.FS(), prRulesPath, func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			if name == prRulesPath && errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return invalid("pr-base rules directory cannot be enumerated")
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		visited++
		if visited > 1000000 || strings.Count(name, "/") > 32 {
			return invalid("pr-base rules walk limit reached")
		}
		if d.IsDir() {
			return nil
		}
		if !prRelative(name) || name == prRulesPath {
			return invalid("pr-base rules path is unsafe")
		}
		names = append(names, name)
		if len(names) > prMaxRules {
			return invalid("pr-base rule file limit reached")
		}
		return nil
	})
	return names, err
}
