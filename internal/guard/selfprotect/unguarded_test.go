// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfprotect_test

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

// unguardedVector is one line of testdata/conformance/selfprotect/unguarded.jsonl.
type unguardedVector struct {
	ID      string `json:"id"`
	Client  string `json:"client"`
	Form    string `json:"form"` // flag, env or none
	Match   string `json:"match"`
	Why     string `json:"why"`
	OS      string `json:"os"`      // linux when absent
	Dialect string `json:"dialect"` // posix when absent
	Cmd     string `json:"cmd"`
	Expect  struct {
		Decision string `json:"decision"`
		RuleID   string `json:"rule_id"`
	} `json:"expect"`
}

func unguardedVectors(t *testing.T) []unguardedVector {
	t.Helper()
	data, err := os.ReadFile("../../../testdata/conformance/selfprotect/unguarded.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	var out []unguardedVector
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := sc.Bytes()
		if bytes.HasPrefix(line, []byte(`{"provenance"`)) || len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var v unguardedVector
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&v); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
		out = append(out, v)
	}
	return out
}

// unguardedFile is the shape of internal/guard/selfprotect/unguarded.yaml as the test reads it.
type unguardedFile struct {
	Schema          string `yaml:"schema"`
	Revision        int    `yaml:"revision"`
	LastReview      string `yaml:"last_review"`
	ReviewedAgainst string `yaml:"reviewed_against"`
	Clients         []struct {
		Client   string   `yaml:"client"`
		Programs []string `yaml:"programs"`
		Packages []string `yaml:"packages"`
		Entries  []struct {
			Flags   []string `yaml:"flags"`
			Env     []string `yaml:"env"`
			EnvNote string   `yaml:"env_note"`
			Basis   string   `yaml:"basis"`
			Source  string   `yaml:"source"`
		} `yaml:"entries"`
	} `yaml:"clients"`
}

// TestUnguardedVectors is acceptance criterion 3 (SEC-38): for each client, every listed flag
// and every listed environment variable, as a prefix assignment, behind env, in its split string
// or set elsewhere in the command line, in a POSIX shell, PowerShell or cmd, is blocked by
// builtin/unguarded-agent; a plain run, the variable on another program and an empty value are not.
func TestUnguardedVectors(t *testing.T) {
	t.Parallel()
	ev := newEvaluator(t)
	vs := unguardedVectors(t)
	if len(vs) < 20 {
		t.Fatalf("%d vectors, want at least 20", len(vs))
	}
	for _, v := range vs {
		t.Run(v.ID, func(t *testing.T) {
			t.Parallel()
			d, _ := ev.shell(t, cmp.Or(v.OS, "linux"), cmp.Or(v.Dialect, "posix"), "interactive", v.Cmd)
			if d.Decision != v.Expect.Decision || v.Expect.RuleID != "" && d.RuleID != v.Expect.RuleID {
				t.Errorf("%q: %s by %s, want %s by %q", v.Cmd, d.Decision, d.RuleID, v.Expect.Decision, v.Expect.RuleID)
			}
		})
	}
}

// TestUnguardedListIsVersionedData is SEC-38's "data with a version" and "covers environment
// equivalents": the list carries a schema, a revision and the date of its last review against
// the weekly client run; every flag entry names its environment equivalents or says why it has
// none; and every flag, every variable and every package of every client has a blocking vector
// for that client.
func TestUnguardedListIsVersionedData(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile("unguarded.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var f unguardedFile
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		t.Fatal(err)
	}
	if f.Schema != "secruna.unguarded-agent/v1" || f.Revision < 1 || f.ReviewedAgainst == "" {
		t.Errorf("schema %q, revision %d, reviewed against %q", f.Schema, f.Revision, f.ReviewedAgainst)
	}
	if _, err := time.Parse(time.DateOnly, f.LastReview); err != nil {
		t.Errorf("last_review %q is not a date: %v", f.LastReview, err)
	}
	vs := unguardedVectors(t)
	covered := func(client, form, match string) bool {
		return slices.ContainsFunc(vs, func(v unguardedVector) bool {
			return v.Client == client && v.Form == form && v.Match == match && v.Expect.Decision == "blocked" && v.Expect.RuleID == "builtin/unguarded-agent"
		})
	}
	envName := regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
	var clients []string
	for _, c := range f.Clients {
		clients = append(clients, c.Client)
		if len(c.Programs) == 0 || len(c.Entries) == 0 {
			t.Errorf("%s: no programs or no entries", c.Client)
		}
		var flags, env int
		for _, e := range c.Entries {
			if len(e.Flags) == 0 && len(e.Env) == 0 || e.Source == "" {
				t.Errorf("%s: an entry without flags and variables, or without a source: %+v", c.Client, e)
			}
			if len(e.Env) == 0 && e.EnvNote == "" || len(e.Env) > 0 && e.Basis != "documented" && e.Basis != "inferred" {
				t.Errorf("%s %v: environment equivalents neither listed with a basis nor explained", c.Client, e.Flags)
			}
			for _, fl := range e.Flags {
				flags++
				if !covered(c.Client, "flag", fl) {
					t.Errorf("%s: flag %q has no blocking vector", c.Client, fl)
				}
			}
			for _, name := range e.Env {
				env++
				if !envName.MatchString(name) {
					t.Errorf("%s: %q is no variable name", c.Client, name)
				}
				if !covered(c.Client, "env", name) {
					t.Errorf("%s: variable %q has no blocking vector", c.Client, name)
				}
			}
		}
		for _, pkg := range c.Packages {
			if !slices.ContainsFunc(vs, func(v unguardedVector) bool {
				return v.Client == c.Client && strings.Contains(v.Cmd, " "+pkg) && v.Expect.RuleID == "builtin/unguarded-agent"
			}) {
				t.Errorf("%s: package %q has no blocking vector", c.Client, pkg)
			}
		}
		if flags == 0 || env == 0 {
			t.Errorf("%s: %d flags and %d variables, want both", c.Client, flags, env)
		}
	}
	if want := []string{"claude-code", "codex", "cursor"}; !slices.Equal(clients, want) {
		t.Errorf("clients %v, want %v", clients, want)
	}
}
