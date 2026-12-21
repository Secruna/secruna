// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"maps"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// emittedDefaults returns every default rule id that the evaluation can emit, taken from the
// code: one per product default key, the rule of an evaluation without an action or policy,
// and the rule of a tool that the MCP registry of a policy decides.
func emittedDefaults(t *testing.T) []string {
	t.Helper()

	ids := []string{merged(t, org("")).Default(nil, LayerUser, nil).Rule}
	for key := range productDefaults() {
		ids = append(ids, plainDefault(key, DecisionAsk).Rule)
	}

	registryRule := merged(t, org(registry)).Default(call("github", "get_issue", pin), LayerUser, nil).Rule
	if !strings.HasPrefix(registryRule, "default/mcp.github.") {
		t.Fatalf("registry rule %q; want default/mcp.github.<key>", registryRule)
	}

	return append(ids, registryRule)
}

// textGaps returns the emitted ids without an entry in catalogue, and the entries under
// prefix that no emitted id reaches. Both are sorted.
func textGaps(catalogue map[string]RuleText, emitted []string, prefix string) (noEntry, noRule []string) {
	reached := map[string]bool{}

	for _, id := range emitted {
		key := RuleTextKey(id)
		if _, ok := catalogue[key]; !ok {
			noEntry = append(noEntry, id)
		}

		reached[key] = true
	}

	for key := range catalogue {
		if strings.HasPrefix(key, prefix) && !reached[key] {
			noRule = append(noRule, key)
		}
	}

	slices.Sort(noEntry)
	slices.Sort(noRule)

	return slices.Compact(noEntry), noRule
}

// TestEveryDefaultRuleHasText: every default rule the evaluation can emit has a name and a
// description in the catalogue, and every default entry of the catalogue belongs to such a
// rule (FR-4.22).
func TestEveryDefaultRuleHasText(t *testing.T) {
	noEntry, noRule := textGaps(RuleTexts(), emittedDefaults(t), "default/")
	if len(noEntry) > 0 {
		t.Errorf("default rules without a catalogue entry: %v", noEntry)
	}

	if len(noRule) > 0 {
		t.Errorf("catalogue entries that no default rule reaches: %v", noRule)
	}
}

// TestRuleTextGapsAreFound is the sabotage twin of TestEveryDefaultRuleHasText: a catalogue
// without one entry, or with an entry for a rule that does not exist, is reported.
func TestRuleTextGapsAreFound(t *testing.T) {
	emitted := emittedDefaults(t)

	for _, removed := range []string{"default/shell.publish", "default/other", "default/mcp.<server>.<key>"} {
		catalogue := maps.Clone(RuleTexts())
		delete(catalogue, removed)

		if noEntry, _ := textGaps(catalogue, emitted, "default/"); len(noEntry) == 0 {
			t.Errorf("without %s: no gap reported", removed)
		}
	}

	catalogue := maps.Clone(RuleTexts())
	catalogue["default/shell.nothing"] = RuleText{Name: "Not a rule", Description: "No rule emits this."}

	if _, noRule := textGaps(catalogue, emitted, "default/"); !slices.Contains(noRule, "default/shell.nothing") {
		t.Errorf("an entry without a rule is not reported: %v", noRule)
	}
}

// TestRuleTextLimits: every name is two to six words, every description one or two sentences
// of at most 400 characters, short enough for a list row and a card (FR-4.22).
func TestRuleTextLimits(t *testing.T) {
	catalogue := RuleTexts()
	if len(catalogue) == 0 {
		t.Fatal("the catalogue is empty")
	}

	for _, key := range slices.Sorted(maps.Keys(catalogue)) {
		text := catalogue[key]
		if n := len(strings.Fields(text.Name)); n < 2 || n > 6 || text.Name != strings.TrimSpace(text.Name) {
			t.Errorf("%s: name %q has %d words; want 2 to 6", key, text.Name, n)
		}

		sentences := strings.Count(text.Description, ". ") + 1
		if n := utf8.RuneCountInString(text.Description); n == 0 || n > 400 || !strings.HasSuffix(text.Description, ".") || sentences > 2 {
			t.Errorf("%s: description %q (%d characters, %d sentences); want 1 or 2 sentences of at most 400 characters", key, text.Description, n, sentences)
		}
	}
}

// TestRuleTextOf: variants of a built-in rule take the entry of their parent, a registry
// decision takes the registry entry, and a rule of a policy document has no entry.
func TestRuleTextOf(t *testing.T) {
	for id, want := range map[string]string{
		"builtin/guard-commands-login":        "builtin/guard-commands",
		"builtin/guard-commands-binary":       "builtin/guard-commands",
		"builtin/guard-introspect-commands":   "builtin/guard-introspect",
		"builtin/guard-files-read-state-tree": "builtin/guard-files-read-state",
		"default/mcp.github.get_*":            "default/mcp.<server>.<key>",
		"default/mcp.unlisted":                "default/mcp.unlisted",
		"default/shell.publish":               "default/shell.publish",
		"org/push-protected-branch":           "org/push-protected-branch",
	} {
		if got := RuleTextKey(id); got != want {
			t.Errorf("RuleTextKey(%q) = %q; want %q", id, got, want)
		}
	}

	want := RuleText{Name: "Publishing or pushing", Description: "Commands that change something other people share: push commits, publish a package, deploy."}
	if got, ok := RuleTextOf("default/shell.publish"); !ok || got != want {
		t.Errorf("RuleTextOf(default/shell.publish) = %+v, %t; want %+v, true", got, ok, want)
	}

	for _, id := range []string{"org/push-protected-branch", "builtin/", "default/", "", "builtin/guard-commands-login-x"} {
		if text, ok := RuleTextOf(id); ok {
			t.Errorf("RuleTextOf(%q) = %+v; want no entry", id, text)
		}
	}
}

// TestExplainNamesTheRule: the trace prints the name of a default or built-in rule before its
// identifier, on the decided-by and would lines; a rule of a policy document keeps its id alone.
func TestExplainNamesTheRule(t *testing.T) {
	e := explainCases(t)["decision-auto-default"]
	e.Decision.RuleID = "default/shell.publish"
	e.Decision.Would = nil

	if got := e.Text(); !strings.Contains(got, "\ndecided by Publishing or pushing · default/shell.publish\n") {
		t.Errorf("trace does not name default/shell.publish:\n%s", got)
	}

	e.Decision.RuleID = "builtin/guard-commands-login"
	if got := e.Text(); !strings.Contains(got, "\ndecided by Switching Guard off or changing it · builtin/guard-commands-login\n") {
		t.Errorf("trace does not name a variant by its parent:\n%s", got)
	}

	e.Decision.RuleID = "org/protect-secrets"
	if got := e.Text(); !strings.Contains(got, "\ndecided by org/protect-secrets\n") {
		t.Errorf("trace of a policy rule changed:\n%s", got)
	}
}
