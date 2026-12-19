// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ciazure_test

import (
	"testing"

	"github.com/secruna/secruna/internal/scan/model"
)

func TestGroupDeclarationProvenance(t *testing.T) {
	files := &memFiles{files: map[string]string{"vars.yml": "variables:\n- group: acme-root\n", "steps.yml": "steps:\n- checkout: self\n  persistCredentials: true\n- script: claude -p review\n"}}
	p := run("variables: [{template: vars.yml}]\nstages:\n- stage: build\n  variables: [{group: acme-stage}]\n  jobs:\n  - job: review\n    variables: [{group: acme-job}]\n    steps: [{template: steps.yml}]\n  - job: other\n    steps: []\n", files)
	jobs := nodesOf(p, model.KindCIJob)
	for i, want := range []int{3, 2} {
		groups, _ := jobs[i].Root().Get("variable_groups")
		if groups.Len() != want {
			t.Fatalf("job %d group declarations = %s, want %d", i, groups.String(), want)
		}
		for k, g := range groups.Items() {
			level, _ := g.Get("level")
			file, _ := g.Get("source_file")
			name, _ := g.Get("name")
			levels := []string{"pipeline", "stage", "job"}
			paths := []string{"vars.yml", rootPath, rootPath}
			lines := []int{2, 4, 7}
			if level.String() != "\""+levels[k]+"\"" || file.String() != "\""+paths[k]+"\"" || name.Loc().Line != lines[k] {
				t.Errorf("group %d: %s at %+v", k, g.String(), name.Loc())
			}
		}
	}
	steps := nodesOf(p, model.KindCIStep)
	diff(t, "checkout", at(steps[0], "persist_credentials"), "true")
	diff(t, "checkout index", at(steps[0], "index"), "0")
	diff(t, "agent index", at(steps[1], "index"), "1")
	diff(t, "checkout source", at(steps[0], "source_file"), `"steps.yml"`)
}

func TestCheckoutPersistenceValues(t *testing.T) {
	for _, tc := range []struct{ value, want string }{
		{"true", "true"},
		{"false", "false"},
		{"True", "true"},
		{"TRUE", "true"},
		{"False", "false"},
		{"FALSE", "false"},
		{"'true'", "true"},
		{"yes", "<unknown:input_unparsed>"},
		{"on", "<unknown:input_unparsed>"},
		{"1", "<unknown:input_unparsed>"},
		{"tRUE", "<unknown:input_unparsed>"},
		{"$(keep)", "<unknown:input_unparsed>"},
		{"[]", "<unknown:input_unparsed>"},
	} {
		p := run("steps:\n- checkout: self\n  persistCredentials: "+tc.value+"\n- script: claude -p review\n", nil)
		diff(t, tc.value, at(first(t, p, model.KindCIStep), "persist_credentials"), tc.want)
	}
}
