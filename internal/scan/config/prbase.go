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
	"maps"
	"os"
	"path"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/pkg/schema"
)

const (
	prManifestPath = ".secruna-pr-base"
	prRulesPath    = ".secruna/rules"
	prMaxRules     = 200
	prMaxEntries   = 1000000 // files and directories of one rules walk
	prMaxSlashes   = 32      // in the path of a rule file
	prDirBatch     = 256     // directory entries held at a time
)

// PRBase holds the validated base snapshot for ADR 0028 level 1 / §10.6.
// A nil Config or Baseline means absent at base; Rules serves the custom
// rules (§4.13).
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
	names, err := prRuleFiles(ctx, root, prMaxEntries)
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
	names, err := prRuleFiles(ctx, root, prMaxEntries)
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
	f, err := prOpen(root, name, false)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, invalid("pr-base file cannot be read within its limit")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return data, nil
}

// prOpen opens a regular file, or a directory when dir is set. It does not
// block, and it checks the type of what it opened: a FIFO or another file put
// in place after an earlier check cannot stall the scan or be read.
func prOpen(root *os.Root, name string, dir bool) (*os.File, error) {
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || info.IsDir() != dir || (!dir && !info.Mode().IsRegular()) {
		_ = f.Close()
		return nil, invalid("pr-base file has the wrong type")
	}
	return f, nil
}

// prRuleFiles lists the rule files below prRulesPath, visiting at most
// maxEntries files and directories. An absent directory has none.
func prRuleFiles(ctx context.Context, root *os.Root, maxEntries int) ([]string, error) {
	w := prWalk{root: root, left: maxEntries}
	if err := w.dir(ctx, prRulesPath); err != nil {
		return nil, err
	}
	// Reported last: which entry a directory lists first must not decide
	// between this error and a limit.
	if w.unsafe {
		return nil, invalid("pr-base rules path is unsafe")
	}
	return w.names, nil
}

type prWalk struct {
	root   *os.Root
	left   int // entries that may still be visited
	names  []string
	unsafe bool
}

// dir reads the directory name in batches, so that a huge directory reaches
// a limit before it is held in memory.
func (w *prWalk) dir(ctx context.Context, name string) error {
	f, err := prOpen(w.root, name, true)
	if name == prRulesPath && errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return invalid("pr-base rules directory cannot be enumerated")
	}
	defer func() { _ = f.Close() }()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		entries, err := f.ReadDir(prDirBatch)
		for _, d := range entries {
			if err := w.entry(ctx, name+"/"+d.Name(), d.IsDir()); err != nil {
				return err
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return invalid("pr-base rules directory cannot be enumerated")
		}
	}
}

func (w *prWalk) entry(ctx context.Context, name string, dir bool) error {
	w.left--
	if w.left < 0 || strings.Count(name, "/") > prMaxSlashes {
		return invalid("pr-base rules walk limit reached")
	}
	if dir {
		return w.dir(ctx, name)
	}
	if len(w.names) == prMaxRules {
		return invalid("pr-base rules walk limit reached")
	}
	w.names = append(w.names, name)
	w.unsafe = w.unsafe || !prRelative(name)
	return nil
}

// Rules returns the base copies of the custom rule files, held in memory, at
// their repository paths below .secruna/rules. ReadDir lists files only.
func (b *PRBase) Rules() fs.FS {
	files := prRulesFS{}
	for name, data := range b.files {
		if data != nil && strings.HasPrefix(name, prRulesPath+"/") {
			files[name] = data
		}
	}
	return files
}

type prRulesFS map[string][]byte

func (r prRulesFS) Open(name string) (fs.File, error) {
	data, ok := r[name]
	if !ok {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	return prRuleFile{bytes.NewReader(data), prRuleInfo{path.Base(name), int64(len(data))}}, nil
}

func (r prRulesFS) ReadDir(dir string) ([]fs.DirEntry, error) {
	var entries []fs.DirEntry
	for _, name := range slices.Sorted(maps.Keys(r)) {
		if path.Dir(name) == dir {
			entries = append(entries, fs.FileInfoToDirEntry(prRuleInfo{path.Base(name), int64(len(r[name]))}))
		}
	}
	if entries == nil {
		return nil, &fs.PathError{Op: "readdir", Path: dir, Err: fs.ErrNotExist}
	}
	return entries, nil
}

type prRuleFile struct {
	*bytes.Reader
	info prRuleInfo
}

func (f prRuleFile) Stat() (fs.FileInfo, error) { return f.info, nil }
func (prRuleFile) Close() error                 { return nil }

type prRuleInfo struct {
	name string
	size int64
}

func (i prRuleInfo) Name() string     { return i.name }
func (i prRuleInfo) Size() int64      { return i.size }
func (prRuleInfo) Mode() fs.FileMode  { return 0o444 }
func (prRuleInfo) ModTime() time.Time { return time.Time{} }
func (prRuleInfo) IsDir() bool        { return false }
func (prRuleInfo) Sys() any           { return nil }
