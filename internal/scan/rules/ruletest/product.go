// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ruletest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/rules"
)

// ErrProductCaseUnsupported means the product engine cannot reproduce the
// case's isolated inputs. The harness result is not product-scan evidence.
var ErrProductCaseUnsupported = errors.New("product scan not assessed: case needs engine input injection")

// VerifyProductRepository checks an already materialised SCN-501 repository
// case through engine.Scan against the same golden and redaction assertions.
// Only SCN-501 is supported: it does not use the host OS or environment facts
// that engine.Scan currently supplies. User roots and case overrides are
// refused before scanning; they need engine injection outside this package.
func VerifyProductRepository(ctx context.Context, c Case, work string, values []string) error {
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
	if (cfg.Scope != "" && cfg.Scope != "repo") || cfg.OS != "" || len(cfg.Env) > 0 || cfg.Container ||
		len(cfg.Rules) > 0 || len(cfg.TrustedHosts) > 0 || len(cfg.TrustedMarketplaces) > 0 {
		return ErrProductCaseUnsupported
	}
	want, err := readExpected(c.Dir)
	if err != nil {
		return err
	}
	res, err := engine.Scan(ctx, engine.Options{
		Paths: []string{filepath.Join(work, unitDir)}, Scope: "repo",
		Home: fixtureHome, Rules: []*rules.Rule{c.Rule},
	})
	if err != nil {
		return fmt.Errorf("product scan: %w", err)
	}
	if !res.Complete || len(res.NotAssessed) > 0 {
		return errors.New("product scan not assessed: incomplete scan or unassessed input")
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
