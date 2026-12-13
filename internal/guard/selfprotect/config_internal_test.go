// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfprotect

import (
	"slices"
	"testing"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/classify"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
)

func TestConfigClassifierDisagrees(t *testing.T) {
	t.Parallel()
	for _, verb := range []string{"set", "unset"} {
		s := policy.Subject{
			Action: &action.Action{Shell: &schema.ActionShell{Segments: []schema.Segment{{Program: "secruna"}, {Program: "true"}}}},
			Args:   [][]string{{"config", verb, "log.detail"}, nil}, Written: []string{"secruna", "true"},
		}
		markLogin(&s, []segment{{program: "secruna", written: "secruna", args: s.Args[0]}})
		if !s.Action.PathsUnresolved || !slices.Contains(s.Action.Shell.Tags, classify.TagSelfModify) || !slices.Contains(s.Action.Shell.Tags, classify.TagIndirection) {
			t.Fatalf("unaligned config was not refused: %+v", s.Action)
		}
	}
}

func TestConfigMarkerPreservesLiteralProgram(t *testing.T) {
	t.Parallel()
	s := policy.Subject{
		Action: &action.Action{Shell: &schema.ActionShell{Segments: []schema.Segment{{Program: "config"}}}},
		Args:   [][]string{{"secruna"}}, Written: []string{"secruna/config"},
	}
	markLogin(&s, []segment{{program: "config", written: "secruna/config", args: s.Args[0]}})
	if s.Written[0] != "secruna/config" {
		t.Fatal("literal script path lost to subsequent policy matching")
	}
}
