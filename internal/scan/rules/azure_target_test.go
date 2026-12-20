// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"errors"
	"strings"
	"testing"
	"testing/fstest"
)

// TestAzureTargetBlock: the rule schema admits the azure-pipelines target,
// SCN-631 to SCN-639 are the Azure Pipelines family of block 6, and an
// unknown target is still refused by the schema.
func TestAzureTargetBlock(t *testing.T) {
	t.Parallel()
	load := func(id, target, release string) error {
		r := strings.NewReplacer("SCN-999", id, "target: mcp", "target: "+target, "release: scan-0.1", "release: "+release)
		_, err := LoadPlans(fstest.MapFS{"r.yaml": {Data: []byte(r.Replace(string(ruleFile("match: {subject: {kind: mcp_server}}"))))}}, Registry{})
		return err
	}
	for _, id := range []string{"SCN-631", "SCN-637", "SCN-638", "SCN-639"} {
		if err := load(id, "azure-pipelines", "scan-0.2"); err != nil {
			t.Errorf("%s with target azure-pipelines: %v", id, err)
		}
	}
	if err := load("SCN-630", "gha", "scan-0.1"); err != nil {
		t.Errorf("SCN-630 with target gha: %v", err)
	}
	var ve *ValidationError
	for _, tc := range [][2]string{
		{"SCN-637", "gha"},
		{"SCN-637", "circleci"},
		{"SCN-607", "azure-pipelines"},
		{"SCN-630", "azure-pipelines"},
		{"SCN-647", "azure-pipelines"},
	} {
		if err := load(tc[0], tc[1], "scan-0.2"); !errors.As(err, &ve) || ve.Check != CheckTarget {
			t.Errorf("%s with target %s: error %v, want check %s", tc[0], tc[1], err, CheckTarget)
		}
	}
	for _, target := range []string{"jenkins", "azure", "Azure-Pipelines"} {
		err := load("SCN-637", target, "scan-0.2")
		if err == nil || !strings.Contains(err.Error(), "/target (enum)") {
			t.Errorf("target %q: error %v, want a schema enum refusal", target, err)
		}
	}
}
