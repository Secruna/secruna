// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ruletest

import (
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/parse/cicircleci"
	"github.com/secruna/secruna/internal/scan/rules"
)

func TestCircleCITextDistinctFingerprints(t *testing.T) {
	plans, err := selectPlans(nil, []string{"SCN-654"})
	if err != nil {
		t.Fatal(err)
	}
	for _, separator := range []string{"\n          ", "; "} {
		t.Run(separator, func(t *testing.T) {
			const unit, file = "local/acme-app", ".circleci/config.yml"
			script := "TEXT=$(git log -1)" + separator + `claude -p "$TEXT"` + separator + `claude -p "$TEXT"`
			data := "version: 2.1\njobs:\n  review:\n    docker: [{image: 'cimg/base:2024.01'}]\n    steps:\n      - run: |\n          " + script + "\n"
			parsed := cicircleci.Parse(t.Context(), cicircleci.Input{Unit: unit, Path: file, Data: []byte(data)})
			units := []caseUnit{{unit: rules.Unit{ID: unit, Nodes: parsed.Nodes}, facts: rules.Facts{Inputs: []string{"local_filesystem"}}}}
			findings, na, err := evaluate(t.Context(), plans, units)
			if err != nil || len(na) != 0 || len(findings) != 2 {
				t.Fatalf("findings=%d not assessed=%v err=%v", len(findings), na, err)
			}
			if findings[0].Fingerprint == findings[1].Fingerprint {
				t.Fatal("separate calls share a fingerprint")
			}
			again, _, err := evaluate(t.Context(), plans, units)
			if err != nil || len(again) != len(findings) {
				t.Fatalf("repeat findings=%d err=%v", len(again), err)
			}
			for i, f := range findings {
				if !strings.HasPrefix(f.Fingerprint, "sha256:") || f.Fingerprint != again[i].Fingerprint {
					t.Error("fingerprint is missing or unstable")
				}
				if f.Location.Path != file || f.Location.StartLine != 6 {
					t.Errorf("location=%+v", f.Location)
				}
			}
		})
	}
}
