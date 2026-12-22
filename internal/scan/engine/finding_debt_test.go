// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/secrets"
)

// TestMessageRedactionKeepsProbeFormsOnly proves that the whole-message
// redaction of scan-engine.md §5.4 step 3 writes the probe form
// <secret:pattern> of a known pattern as the log form [REDACTED:pattern],
// which keeps the pattern name and which the last-line scan of §5.4 step 5
// does not redact again, and still redacts a secret in the rest of the
// message, including one written next to a probe form.
func TestMessageRedactionKeepsProbeFormsOnly(t *testing.T) {
	t.Parallel()
	r := scn501Rule(t)
	r.Report.Message = "{{redacted}} " + token(3) + " {{redacted}}" + token(5)
	r.Report.Evidence = map[string]rules.Evidence{
		"redacted": {From: "path:/env/GITHUB_TOKEN", Fn: "redact"},
	}
	got, err := Build(r, mcpRaws(t, r, ".mcp.json", render(skeletonDoc(token(0)), "  ", "\n")))
	if err != nil || len(got) != 1 {
		t.Fatalf("Build() = %d findings, %v; want 1", len(got), err)
	}
	msg := got[0].Message
	if strings.Count(msg, "[REDACTED:github_token]") != 2 || strings.Contains(msg, "<secret:") {
		t.Errorf("message %q does not write both probe forms in the log form", msg)
	}
	if late := secrets.Detect(msg, "message"); len(late) != 0 {
		t.Errorf("message %q would be redacted late: %v", msg, late)
	}
	if windows(msg, token(3), 10) || windows(msg, token(5), 10) {
		t.Errorf("message %q holds part of a secret", msg)
	}
}

// TestRedactMessageUnknownProbeForm proves that only the probe form of a
// pattern of the table is kept: any other <secret:...> text is redacted as
// free text, so a scanned value cannot hide a secret behind the form.
func TestRedactMessageUnknownProbeForm(t *testing.T) {
	t.Parallel()
	hidden := "<secret:" + token(7) + ">"
	if got := redactMessage("x " + hidden + " y"); strings.Contains(got, token(7)[4:]) {
		t.Errorf("redactMessage kept a secret inside an unknown probe form: %q", got)
	}
}

// TestEvidenceListsAndMapsAreBounded proves that a list or map evidence value
// is cut to maxEvidenceItems items, also for fn: keys, and that map keys are
// redacted (scan-engine.md §5.4 step 3).
func TestEvidenceListsAndMapsAreBounded(t *testing.T) {
	t.Parallel()
	const n = 3 * maxEvidenceItems
	items := make([]model.Value, n)
	members := make([]model.Member, n)
	for i := range n {
		items[i] = model.NewString(fmt.Sprintf("item-%04d", i), "", model.Loc{})
		members[i] = model.Member{Key: fmt.Sprintf("key-%04d", i), Value: model.NewInt(int64(i), model.Loc{})}
	}
	list, _ := must(t, "", model.NewList(items, model.Loc{})).([]any)
	m, _ := must(t, "", model.NewMap(members, model.Loc{})).(map[string]any)
	keys, _ := must(t, "keys", model.NewMap(members, model.Loc{})).([]any)
	if len(list) != maxEvidenceItems || len(m) != maxEvidenceItems || len(keys) != maxEvidenceItems {
		t.Errorf("evidence sizes = %d, %d, %d; want %d each", len(list), len(m), len(keys), maxEvidenceItems)
	}
	if list[0] != "item-0000" || keys[0] != "key-0000" || m["key-0000"] != int64(0) {
		t.Errorf("evidence does not keep the first items in order: %v %v", list[0], keys[0])
	}

	secretKey := model.NewMap([]model.Member{{Key: "k " + token(9), Value: model.NewBool(true, model.Loc{})}}, model.Loc{})
	for _, fn := range []string{"", "keys"} {
		out, err := json.Marshal(must(t, fn, secretKey))
		if err != nil || windows(string(out), token(9), 10) {
			t.Errorf("fn %q: map key not redacted: %s (%v)", fn, out, err)
		}
	}
}

// TestSecretSummaryEvidenceIsSummarise ties the production path of
// evidence.secret (a probe's Summary) to secrets.Summarise for patterns with
// and without a public prefix: the engine shows no more than the unit-tested
// summary.
func TestSecretSummaryEvidenceIsSummarise(t *testing.T) {
	t.Parallel()
	cases := []struct{ value, key string }{
		{token(1), ""},
		{"correct-horse-battery-staple", "password"},
	}
	for _, c := range cases {
		v := model.NewString(c.value, c.key, model.Loc{})
		probe, ok := v.Secret()
		if !ok {
			t.Fatalf("%q under key %q is not detected", c.value[:4], c.key)
		}
		got := must(t, "secret_summary", v)
		if want := secrets.Summarise(probe.Pattern(), c.value); got != want {
			t.Errorf("pattern %s: evidence = %+v, want %+v", probe.Pattern(), got, want)
		}
	}
}

// must is apply for the tests above; apply never fails for these functions.
func must(t *testing.T, fn string, v model.Value) any {
	t.Helper()
	out, err := apply(fn, v, maxEvidence)
	if err != nil {
		t.Fatalf("apply(%q) = %v", fn, err)
	}
	return out
}
