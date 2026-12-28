// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ruletest

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/platform/paths"
	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/schema"
)

// ErrProductCaseUnsupported means the product engine cannot reproduce the
// case's isolated inputs. The harness result is not product-scan evidence.
var ErrProductCaseUnsupported = errors.New("product scan not assessed: case needs engine input injection")

// VerifyProduct checks an already materialised SCN-501 case through
// engine.Scan against the same golden and redaction assertions. Only SCN-501
// is supported: it does not read the operating system or environment of a
// repository unit, which engine.Scan takes from the host. The user unit reads
// home/ and managed/ under work through an injected operating system and file
// system, never the host's. Allow-lists and repository walk overrides are
// passed to the engine; other unsupported overrides are refused before scanning.
func VerifyProduct(ctx context.Context, c Case, work string, values []string) error {
	if c.Rule == nil {
		return errNoRule
	}
	if c.Rule.ID != "SCN-501" {
		return ErrProductCaseUnsupported
	}
	cfg, err := readCaseConfig(c.Dir)
	if err != nil {
		return err
	}
	if len(cfg.Env) > 0 || cfg.Container || len(cfg.Rules) > 0 || len(cfg.Flags) > 0 ||
		len(cfg.ExpectedNotAssessed) > 0 || cfg.Feed != nil || len(cfg.ConfigChanged) > 0 {
		return ErrProductCaseUnsupported
	}
	want, err := readExpected(c.Dir)
	if err != nil {
		return err
	}
	opts := engine.Options{Scope: cmp.Or(cfg.Scope, "repo"), Home: fixtureHome, Rules: []*rules.Rule{c.Rule}}
	opts.AllowLists, opts.UserAllowLists = scanConfig(cfg), scanConfig(cfg)
	opts.ExcludePaths, opts.MaxFileBytes = cfg.walk.ExcludePaths, cfg.walk.MaxFileBytes
	if cfg.reads(treeRepo) {
		opts.Paths = []string{filepath.Join(work, unitDir)}
	}
	if cfg.reads(treeHome) {
		fsys := newCaseFS(work, cmp.Or(cfg.OS, "linux"))
		opts.User = &engine.UserEnv{Env: fsys.env(), FS: fsys}
	}
	res, err := engine.Scan(ctx, opts)
	if err != nil {
		return fmt.Errorf("product scan: %w", err)
	}
	if !res.Complete {
		return fmt.Errorf("product scan not assessed: incomplete scan: %s", res.IncompleteReason)
	}
	for _, n := range res.NotAssessed {
		if cfg.reads(treeHome) && n.Unit == userUnit && unreadLocation(cmp.Or(cfg.OS, "linux"), n) {
			continue
		}
		return fmt.Errorf("product scan not assessed: %s %s: %s", n.RuleID, n.Path, n.Reason)
	}
	if err := checkSubjects(c.Rule, []caseUnit{{unit: rules.Unit{Nodes: res.Nodes}}}); err != nil {
		return err
	}
	rendered, err := json.Marshal(res.Findings)
	if err != nil {
		return fmt.Errorf("product findings: %w", err)
	}
	if err := CheckRedaction(rendered, values); err != nil {
		return err
	}
	var got []any
	if err := json.Unmarshal(rendered, &got); err != nil {
		return fmt.Errorf("product findings: %w", err)
	}
	sortFindings(got)
	return compare(c, want, got)
}

// unreadLocation reports whether n is the record of a discovery row that no
// scan of a user unit on goos reads (such as MDM policy sources). Every such
// scan has these records; they do not depend on the case.
func unreadLocation(goos string, n schema.NotAssessed) bool {
	return n.RuleID == "" && n.Path == "" && slices.ContainsFunc(discover.Table(), func(r discover.Row) bool {
		return r.Base != discover.BaseRepo && r.Path.For(goos) != "" && r.NotRead != "" &&
			r.NotAssessed != "" && r.NotAssessed == n.Reason && r.Detail == n.Detail
	})
}

// windowsHome is fixtureHome of a case with os: windows.
const windowsHome = `C:\Users\alice`

// caseFS serves the absolute paths of the case's operating system from the
// materialised trees: a path under the home directory from home/, any other
// from managed/. fs.FS refuses a name that leaves the work directory.
type caseFS struct {
	fsys fs.FS
	os   string
	home string
}

func newCaseFS(work, goos string) caseFS {
	home := fixtureHome
	if goos == "windows" {
		home = windowsHome
	}
	return caseFS{fsys: os.DirFS(work), os: goos, home: home}
}

// env is the user environment of the case: no variable of the host is seen.
func (c caseFS) env() paths.Env {
	return paths.Env{
		OS: c.os, Home: c.home,
		LookupEnv: func(string) (string, bool) { return "", false },
		Exists: func(name string) bool {
			fi, err := c.Lstat(name)
			return err == nil && fi.IsDir()
		},
	}
}

// key maps an absolute path of the case to its name under the work directory.
func (c caseFS) key(name string) string {
	slash := func(p string) string {
		if c.os == "windows" {
			p = strings.TrimPrefix(strings.ReplaceAll(p, `\`, "/"), "C:")
		}
		return path.Clean("/" + p)
	}
	p, home := slash(name), slash(c.home)
	if rest, ok := strings.CutPrefix(p, home); ok && (rest == "" || rest[0] == '/') {
		return treeHome + rest
	}
	return path.Join(treeManaged, p)
}

func (c caseFS) ReadDir(name string, _ int) ([]fs.DirEntry, error) {
	return fs.ReadDir(c.fsys, c.key(name))
}

func (c caseFS) Lstat(name string) (fs.FileInfo, error) {
	return fs.Stat(c.fsys, c.key(name))
}

func (c caseFS) Open(name string) (io.ReadCloser, error) {
	return c.fsys.Open(c.key(name))
}
