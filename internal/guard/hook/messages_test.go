// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// specTexts reads testdata/messages-3.2.tsv: one line per code span of the "Exact text" column
// of guard-runtime §3.2, as "<row label>\t<span>". The file is extracted from the document
// by this command, not typed, so the expected texts are the document's and not the author's of
// messages.go; re-run it and diff the output against the file to check the transcription:
//
//	sed -n '/^### 3.2 Message texts/,/^\*\*Agent-facing/p' guard-runtime |
//	  perl -CSD -ne 'next unless /^\| `/; chomp; /^\| (.*?) \| (.*) \|$/ or next;
//	    ($l,$c)=($1,$2); $l =~ s/`//g; while ($c =~ /`([^`]*)`/g) { print "$l\t$1\n" }'
func specTexts(t *testing.T) map[string][]string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "messages-3.2.tsv"))
	if err != nil {
		t.Fatalf("read the §3.2 texts: %v", err)
	}
	out := map[string][]string{}
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		label, text, ok := strings.Cut(line, "\t")
		if !ok {
			t.Fatalf("malformed line %q", line)
		}
		out[label] = append(out[label], text)
	}
	return out
}

// fill substitutes the placeholders of a §3.2 text with the values the test renders.
func fill(template string) string {
	return strings.NewReplacer(
		"<reason>", testReason, "<id>", testRule, "<d_id>", testDID, "<r_id>", "r_1", "<group>", "security",
		"<HH:MM>", "14:07", "<timeout in minutes>", "15", "<n>", "30",
		"<comment, redacted, ≤ 200 characters>", "Use the staging bucket",
	).Replace(template)
}

// TestMessageTextsMatchSpec compares every message with the exact text of guard-runtime §3.2
// as extracted from the document (acceptance criterion 1), and fails when a row of the table
// or a situation of messages.go is not compared, including explicit divergences below.
func TestMessageTextsMatchSpec(t *testing.T) {
	spec := specTexts(t)
	row := func(label string, i int) string {
		if i >= len(spec[label]) {
			t.Fatalf("§3.2 row %q has %d texts, want more than %d", label, len(spec[label]), i)
		}
		return spec[label][i]
	}
	const (
		lBlocked = "deny (blocked)"
		lDenied  = "deny, approver denied"
		lStale   = "ask_native or deny_grant_needed under a stale policy, interactive (SEC-159)"
	)
	base := MessageInput{
		Reason: testReason, RuleID: testRule, DecisionID: testDID, RequestID: "r_1", Group: "security",
		At: time.Date(2026, 11, 24, 15, 7, 0, 0, time.FixedZone("CET", 3600)), TimeoutMinutes: 15,
	}
	with := func(s Situation, edit func(*MessageInput)) MessageInput {
		in := base
		in.Situation = s
		if edit != nil {
			edit(&in)
		}
		return in
	}
	stale := func(in *MessageInput) { in.StaleHours = 30 }
	hint := row(lBlocked, 3) // the example agent_hint of the row, with its leading space
	note := row(lStale, 0)

	cases := []struct {
		label string
		in    MessageInput
		want  string
	}{
		{lBlocked, with(SituationBlocked, nil), strings.Replace(row(lBlocked, 0), "<hint>", "", 1)},
		{lBlocked, with(SituationBlocked, func(in *MessageInput) { in.Hint = strings.TrimPrefix(hint, " ") }), strings.Replace(row(lBlocked, 0), "<hint>", hint, 1)},
		{"ask_native", with(SituationAskNative, nil), row("ask_native", 0)},
		{lStale, with(SituationAskNative, stale), row("ask_native", 0) + note},
		{"deny_grant_needed", with(SituationGrantNeeded, nil), row("deny_grant_needed", 0)},
		{lStale, with(SituationGrantNeeded, stale), row("deny_grant_needed", 0) + note},
		{"deny_waiting", with(SituationWaiting, nil), row("deny_waiting", 0)},
		{lDenied, with(SituationApproverDenied, func(in *MessageInput) { in.Comment = "Use the staging bucket" }), row(lDenied, 0)},
		{lDenied, with(SituationApproverDenied, nil), row(lDenied, 1)},
		{"deny, expired", with(SituationExpired, nil), row("deny, expired", 0)},
		{"deny, lapsed", with(SituationLapsed, nil), row("deny, lapsed", 0)},
		{"deny, unreachable", with(SituationUnreachable, nil), row("deny, unreachable", 0)},
		{"deny, device revoked", with(SituationRevoked, nil), row("deny, device revoked", 0)},
		{"deny, Guard below the organisation minimum", with(SituationOutdated, nil), row("deny, Guard below the organisation minimum", 0)},
		{"deny, emergency switch (FR-4.17)", with(SituationEmergency, nil), row("deny, emergency switch (FR-4.17)", 0)},
		{"deny, unattended Ask", with(SituationUnattended, nil), row("deny, unattended Ask", 0)},
		{
			"deny, unattended session under a stale policy (SEC-159, §14.5)", with(SituationStaleUnattended, stale),
			row("deny, unattended session under a stale policy (SEC-159, §14.5)", 0),
		},
		{"fail_closed", with(SituationFailClosed, nil), row("fail_closed", 0)},
		{"pre_approve (log only; Claude Code shows it in its debug log)", with(SituationPreApprove, nil), row("pre_approve (log only; Claude Code shows it in its debug log)", 0)},
	}

	labels, situations := map[string]bool{}, map[Situation]bool{}
	for _, c := range cases {
		labels[c.label], situations[c.in.Situation] = true, true
		want := fill(c.want)
		if strings.ContainsAny(want, "<>") {
			t.Fatalf("%s: a placeholder is left in the expected text %q", c.label, want)
		}
		if got := Message(nil, c.in); got != want {
			t.Errorf("%s (%s):\n got  %q\n want %q", c.label, c.in.Situation, got, want)
		}
	}
	for label := range spec {
		if !labels[label] {
			t.Errorf("§3.2 row %q is not compared", label)
		}
	}
	for _, c := range messageDivergences() {
		situations[c.in.Situation] = true
		if got := Message(nil, c.in); got != c.want {
			t.Errorf("%s divergence:\n got  %q\n want %q", c.in.Situation, got, c.want)
		}
	}
	for _, s := range allSituations() {
		if !situations[s] {
			t.Errorf("situation %s is not compared with §3.2", s)
		}
	}
}

// TestMessageDivergencesFromSpec pins the texts that differ from the §3.2 templates until the
// document is aligned: a comment that ends its own sentence gets no second full stop (as the
// hook-io example deny_approver_denied shows), and an emergency suspension whose end Control did
// not send names no time instead of a made-up one. Outside-hours refusals have no §3.2 row yet;
// their return time includes the UTC date so a multi-day closure is unambiguous.
func TestMessageDivergencesFromSpec(t *testing.T) {
	for _, c := range messageDivergences() {
		if got := Message(nil, c.in); got != c.want {
			t.Errorf("%s:\n got  %q\n want %q", c.in.Situation, got, c.want)
		}
	}
}

func messageDivergences() []struct {
	in   MessageInput
	want string
} {
	return []struct {
		in   MessageInput
		want string
	}{
		{MessageInput{Situation: SituationApproverDenied, RequestID: "r_1", Comment: "Not before the release review."}, `Secruna Guard: DENIED by an approver (request r_1): "Not before the release review." Do not retry.`},
		{MessageInput{Situation: SituationApproverDenied, RequestID: "r_1", Comment: "Why now?"}, `Secruna Guard: DENIED by an approver (request r_1): "Why now?" Do not retry.`},
		{MessageInput{Situation: SituationApproverDenied, RequestID: "r_1", Comment: "No!"}, `Secruna Guard: DENIED by an approver (request r_1): "No!" Do not retry.`},
		{MessageInput{Situation: SituationApproverDenied, RequestID: "r_1", Comment: "Use staging"}, `Secruna Guard: DENIED by an approver (request r_1): "Use staging". Do not retry.`},
		{MessageInput{Situation: SituationEmergency, RuleID: testRule}, "Secruna Guard: BLOCKED — approvals are suspended by your organisation (rule " + testRule + "). Do not retry."},
		{MessageInput{Situation: SituationOutsideHours, RuleID: testRule}, "Secruna Guard: DENIED — outside working hours (rule " + testRule + "). Tell the user; do not retry."},
		{
			MessageInput{Situation: SituationOutsideHours, RuleID: testRule, At: time.Date(2026, 12, 21, 8, 0, 0, 0, time.FixedZone("CET", 3600))},
			"Secruna Guard: DENIED — outside working hours; approvers return at 2026-12-21 07:00 UTC (rule " + testRule + "). Tell the user; do not retry.",
		},
	}
}

// TestMessageCapsInCharacters proves the reason and the comment are capped at 200 characters
// (§3.2), not bytes, and that the cap never cuts a redaction token.
func TestMessageCapsInCharacters(t *testing.T) {
	r200 := strings.Repeat("é", 200) // 400 bytes
	blocked := func(reason string) string {
		return Message(nil, MessageInput{Situation: SituationBlocked, Reason: reason, RuleID: testRule})
	}
	want := "Secruna Guard: BLOCKED — " + r200 + " (rule " + testRule + "). Do not retry."
	if got := blocked(r200); got != want {
		t.Errorf("a reason of 200 characters is changed:\n got  %q\n want %q", got, want)
	}
	if got := blocked(r200 + "x"); got != want {
		t.Errorf("a reason of 201 characters is not cut to 200:\n got  %q\n want %q", got, want)
	}
	denied := Message(nil, MessageInput{Situation: SituationApproverDenied, RequestID: "r_1", Comment: r200 + "x"})
	if want := `Secruna Guard: DENIED by an approver (request r_1): "` + r200 + `". Do not retry.`; denied != want {
		t.Errorf("comment:\n got  %q\n want %q", denied, want)
	}
	for pad := 170; pad <= 200; pad++ {
		got := blocked(strings.Repeat("é", pad) + " " + markerSecret)
		reason := strings.TrimSuffix(strings.TrimPrefix(got, "Secruna Guard: BLOCKED — "), " (rule "+testRule+"). Do not retry.")
		if strings.Contains(got, markerRaw) || utf8.RuneCountInString(reason) > maxReason ||
			(strings.Contains(reason, "[RED") && !strings.Contains(reason, markerRedacted)) {
			t.Errorf("pad %d: %q", pad, got)
		}
	}
}

func TestOutsideHoursMessage(t *testing.T) {
	got := Message(nil, MessageInput{Situation: "outside_hours", RuleID: testRule})
	if !strings.Contains(got, "outside working hours") || strings.Contains(got, "00:00") {
		t.Fatal(got)
	}
}
