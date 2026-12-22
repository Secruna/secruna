// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cirecipes

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// precisionList is testdata/corpus/precision/repos.yaml, the list of public
// repositories the precision review covers.
type precisionList struct {
	CISystems []precisionSystem `yaml:"ci_systems"`
}

type precisionSystem struct {
	System string   `yaml:"system"`
	Files  []string `yaml:"files"`
	Rules  []string `yaml:"rules"`
	Target int      `yaml:"target"`
	Repos  []string `yaml:"repos"`
}

// TestPrecisionReviewList checks that the precision review list names the
// GitLab CI, Azure Pipelines, Bitbucket Pipelines and CircleCI systems, each
// with a target of ten public repositories, the rules of its family and only
// pinned `owner/repo@<commit sha>` entries. An absent, unparsable or
// incomplete list fails.
func TestPrecisionReviewList(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "corpus", "precision", "repos.yaml"))
	if err != nil {
		t.Fatalf("precision review list: %v", err)
	}

	var list precisionList

	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)

	if err := dec.Decode(&list); err != nil {
		t.Fatalf("precision review list does not parse: %v", err)
	}

	want := map[string]string{
		"gitlab-ci":           "62",
		"azure-pipelines":     "63",
		"bitbucket-pipelines": "64",
		"circleci":            "65",
	}

	var got []string

	pinned := regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$`)

	for _, s := range list.CISystems {
		family, ok := want[s.System]
		if !ok {
			t.Errorf("unknown CI system %q", s.System)

			continue
		}

		got = append(got, s.System)

		if s.Target != 10 {
			t.Errorf("%s: target %d, want 10", s.System, s.Target)
		}

		if len(s.Files) == 0 {
			t.Errorf("%s: no selection files", s.System)
		}

		if len(s.Rules) == 0 {
			t.Errorf("%s: no rules", s.System)
		}

		pages, err := filepath.Glob(filepath.Join("..", "..", "..", "docs", "scan", "rules", "SCN-"+family+"[0-9].md"))
		if err != nil || len(pages) == 0 {
			t.Errorf("%s: no rule pages for SCN-%sx (%v)", s.System, family, err)
		}

		var implemented []string
		for _, p := range pages {
			implemented = append(implemented, strings.TrimSuffix(filepath.Base(p), ".md"))
		}

		slices.Sort(implemented)

		if !slices.Equal(slices.Sorted(slices.Values(s.Rules)), implemented) {
			t.Errorf("%s: rules %v, want the rules with a page %v", s.System, s.Rules, implemented)
		}

		if len(s.Repos) > s.Target {
			t.Errorf("%s: %d repositories, more than the target %d", s.System, len(s.Repos), s.Target)
		}

		for _, r := range s.Repos {
			if !pinned.MatchString(r) {
				t.Errorf("%s: entry %q is not owner/repo@<commit sha>", s.System, r)
			}
		}
	}

	slices.Sort(got)

	if !slices.Equal(got, []string{"azure-pipelines", "bitbucket-pipelines", "circleci", "gitlab-ci"}) {
		t.Errorf("CI systems %v, want each of the four exactly once", got)
	}
}
