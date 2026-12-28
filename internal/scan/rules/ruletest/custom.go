// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ruletest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/rules"
)

var errCustomCaseUnsupported = errors.New("case.yaml: a custom rule case supports only repository scope, rules and expected_not_assessed")

// VerifyCustom runs one co-located case of a custom rule (scan-engine
// §4.13 item 5) through engine.Scan: it materialises the case under work,
// scans the repository tree with the rule and the other rules of set that
// case.yaml names, and compares the findings with expected.json as Verify
// does. A case.yaml that sets an input the product scan cannot inject (a
// user scope, an OS, environment variables, scan configuration, flags or a
// feed) is refused, never ignored; an incomplete scan or an unexpected
// not_assessed record fails the case.
func VerifyCustom(ctx context.Context, set []*rules.Rule, c Case, work string) (err error) {
	if c.Rule == nil {
		return errNoRule
	}
	defer func() {
		if err != nil {
			err = fmt.Errorf("ruletest: %s/%s: %w", c.Rule.ID, c.Test.Case, err)
		}
	}()
	if err := refuseLinks(c.Dir); err != nil {
		return err
	}
	cfg, err := readCaseConfig(c.Dir)
	if err != nil {
		return err
	}
	if (cfg.Scope != "" && cfg.Scope != "repo") || cfg.OS != "" || len(cfg.Env) > 0 || cfg.Container ||
		len(cfg.TrustedHosts) > 0 || len(cfg.ReadonlyServers) > 0 || len(cfg.TrustedMarketplaces) > 0 ||
		len(cfg.Flags) > 0 || len(cfg.AcceptTagPinningFor) > 0 || cfg.Feed != nil || len(cfg.ConfigChanged) > 0 || cfg.ScanYAML.Kind != 0 {
		return errCustomCaseUnsupported
	}
	if _, err := os.Lstat(filepath.Join(c.Dir, treeIntrospect)); err == nil {
		return errors.New("introspect/ is not supported by custom rule cases")
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("cannot inspect introspect/: %w", err)
	}
	ruleSet := []*rules.Rule{c.Rule}
	for _, id := range cfg.Rules {
		i := slices.IndexFunc(set, func(r *rules.Rule) bool { return r.ID == id })
		if i < 0 {
			return fmt.Errorf("case.yaml: rules names an unknown rule %q", id)
		}
		ruleSet = append(ruleSet, set[i])
	}
	values, err := materialise(c.Dir, c.Seed, work, cfg)
	if err != nil {
		return err
	}
	want, err := readExpected(c.Dir)
	if err != nil {
		return err
	}
	res, err := engine.Scan(ctx, engine.Options{
		Paths: []string{filepath.Join(work, unitDir)}, Scope: "repo", Home: fixtureHome, Rules: ruleSet,
	})
	if err != nil {
		return fmt.Errorf("scan: %w", err)
	}
	if !res.Complete {
		return errors.New("scan incomplete")
	}
	var na []string
	for _, n := range res.NotAssessed {
		na = append(na, strings.TrimSpace(n.RuleID+" "+n.Path)+": "+n.Reason)
	}
	if err := checkNotAssessed(na, cfg.ExpectedNotAssessed); err != nil {
		return err
	}
	if err := checkSubjects(c.Rule, []caseUnit{{unit: rules.Unit{Nodes: res.Nodes}}}); err != nil {
		return err
	}
	rendered, err := json.Marshal(res.Findings)
	if err != nil {
		return fmt.Errorf("render findings: %w", err)
	}
	if err := CheckRedaction(rendered, values); err != nil {
		return err
	}
	var got []any
	if err := json.Unmarshal(rendered, &got); err != nil {
		return fmt.Errorf("render findings: %w", err)
	}
	sortFindings(got)
	return compare(c, want, got)
}

// refuseLinks refuses a case of the scanned repository whose <id>.tests
// directory, case directory or case file is a symbolic link. Metadata must
// be regular files: opening a FIFO could block before the scan starts.
// materialise refuses a linked tree and a link inside one.
func refuseLinks(dir string) error {
	for i, p := range []string{
		filepath.Dir(dir), dir, filepath.Join(dir, "case.yaml"),
		filepath.Join(dir, "expected.json"), filepath.Join(dir, "tree.git-index.yaml"),
	} {
		fi, err := os.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("cannot inspect %s: %w", filepath.Base(p), err)
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%s is a symbolic link", filepath.Base(p))
		}
		if i < 2 && !fi.IsDir() {
			return fmt.Errorf("%s is not a directory", filepath.Base(p))
		}
		if i >= 2 && !fi.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular file", filepath.Base(p))
		}
	}
	return nil
}
