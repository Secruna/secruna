// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// TestNativePromptRowsRecordObservations proves that every native_prompt row of
// internal/guard/adapters/nativeprompt.yaml records the client versions and the prompt answers
// that the client runs really observed, and that each observed version lies inside the row's range.
// A row names exactly one observed version, so a version nobody ran resolves Ask to the local
// grant. A row whose "No" answer was never sent says so in the data instead of only in prose.
func TestNativePromptRowsRecordObservations(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "adapters", "nativeprompt.yaml"))
	if err != nil {
		t.Fatalf("read the capability table: %v", err)
	}
	var doc struct {
		NativePrompt []struct {
			Versions         string   `yaml:"versions"`
			ObservedVersions []string `yaml:"observed_versions"`
			AnswersObserved  []string `yaml:"answers_observed"`
		} `yaml:"native_prompt"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse the capability table: %v", err)
	}
	for i, r := range doc.NativePrompt {
		if len(r.ObservedVersions) == 0 {
			t.Errorf("native_prompt row %d: no observed_versions", i)
		}
		for _, v := range r.ObservedVersions {
			if !inVersions(r.Versions, v) {
				t.Errorf("native_prompt row %d: observed version %q is outside versions %q", i, v, r.Versions)
			}
		}
		// A range would also list the versions between and around the observed ones.
		if !slices.Contains(r.ObservedVersions, r.Versions) {
			t.Errorf("native_prompt row %d: versions %q is not one observed version of %q", i, r.Versions, r.ObservedVersions)
		}
		if len(r.AnswersObserved) == 0 {
			t.Errorf("native_prompt row %d: no answers_observed", i)
		}
		for _, a := range r.AnswersObserved {
			if a != "yes" && a != "no" {
				t.Errorf("native_prompt row %d: answers_observed %q, want yes or no", i, a)
			}
		}
	}
}

// TestNativePromptFileShape parses every section of nativeprompt.yaml, including the records
// native_ask never reads, against the §4.4 shape: no unknown member, event is one event name,
// and versions is "any" or comma-separated comparisons that the loader's grammar accepts. A row
// of the record sections names one surface: "any" would claim more than a client run can show.
func TestNativePromptFileShape(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "adapters", "nativeprompt.yaml"))
	if err != nil {
		t.Fatalf("read the capability table: %v", err)
	}
	type row struct {
		Client           string    `yaml:"client"`
		Surface          string    `yaml:"surface"`
		Versions         string    `yaml:"versions"`
		Build            string    `yaml:"build"`
		Event            yaml.Node `yaml:"event"`
		PermissionModes  []string  `yaml:"permission_modes"`
		RunModes         yaml.Node `yaml:"run_modes"`
		Evidence         string    `yaml:"evidence"`
		ObservedVersions []string  `yaml:"observed_versions"`
		AnswersObserved  []string  `yaml:"answers_observed"`
		Note             string    `yaml:"note"`
		Reason           string    `yaml:"reason"`
	}
	var doc struct {
		Schema            string `yaml:"schema"`
		VerifiedAt        string `yaml:"verified_at"`
		NativePrompt      []row  `yaml:"native_prompt"`
		CursorCofiring    []row  `yaml:"cursor_cofiring"`
		ObservedNotListed []row  `yaml:"observed_not_listed"`
		NotObserved       []row  `yaml:"not_observed"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("parse the capability table: %v", err)
	}
	sections := map[string][]row{
		"native_prompt": doc.NativePrompt, "observed_not_listed": doc.ObservedNotListed, "not_observed": doc.NotObserved,
	}
	for _, name := range []string{"native_prompt", "observed_not_listed", "not_observed"} {
		for i, r := range sections[name] {
			if r.Client == "" || r.Surface == "" {
				t.Errorf("%s row %d: client and surface are required", name, i)
			}
			if name != "native_prompt" && r.Surface == "any" {
				t.Errorf("%s row %d: surface is any, want the one surface the record is about", name, i)
			}
			if r.Event.Kind != 0 && (r.Event.Kind != yaml.ScalarNode || r.Event.Value == "") {
				t.Errorf("%s row %d: event must be one event name", name, i)
			}
			if !validVersions(r.Versions) {
				t.Errorf("%s row %d: versions %q is neither any nor a list of comparisons", name, i, r.Versions)
			}
		}
	}
}

func validVersions(s string) bool {
	if s == "any" {
		return true
	}
	if s == "" {
		return false
	}
	for c := range strings.SplitSeq(s, ",") {
		c = strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(c), "<>="))
		if _, ok := parseVersion(c); !ok {
			return false
		}
	}
	return true
}
