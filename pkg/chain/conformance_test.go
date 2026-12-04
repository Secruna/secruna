// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package chain_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/chain"
	"github.com/secruna/secruna/pkg/schema/conformance"
)

const (
	auditRef    = "../../docs/examples/audit/audit_ref.py"
	auditExport = "../../docs/examples/audit/export/audit-2026-11.jsonl"
	guardLog    = "../../docs/examples/guard/events-2026-11-22.jsonl"
	guardHead   = "../../docs/examples/guard/chain-head.json"
)

// vector is one line of testdata/conformance/chain.jsonl, written by chain_gen.py.
type vector struct {
	Name  string     `json:"name"`
	Check *string    `json:"check"`
	From  chain.Link `json:"from"`
	Lines []string   `json:"lines"`
	// Reference is what verify_records of audit_ref.py returns for Lines.
	Reference struct {
		Status      string `json:"status"`
		Records     int    `json:"records"`
		Erased      int    `json:"erased_payloads"`
		LastSeq     int64  `json:"last_seq"`
		LastHash    string `json:"last_hash"`
		Line        int64  `json:"line"`
		Seq         *int64 `json:"seq"`
		Reason      string `json:"reason"`
		ExpectedSeq *int64 `json:"expected_seq"`
	} `json:"reference"`
}

// outcome is a verification result in terms that both implementations share.
type outcome struct {
	OK      bool
	Records int
	Erased  int
	Head    chain.Link
	Seq     int64
	Reason  chain.Reason
}

// want maps the reference result to the result of pkg/chain. The reference reports the seq member
// of the failing record and its line; pkg/chain reports the position, which is from.Seq + line.
// The reference reason seq_gap_or_reorder is seq_gap when the record's seq is above the expected
// one and seq_repeat otherwise; not_json is parse_error. The other reasons are the same.
func (v vector) want(t *testing.T) outcome {
	t.Helper()

	r := v.Reference
	if r.Status == "ok" {
		return outcome{OK: true, Records: r.Records, Erased: r.Erased, Head: chain.Link{Seq: r.LastSeq, Hash: r.LastHash}}
	}

	if r.Status != "failed" || r.Line < 1 {
		t.Fatalf("reference result %+v is neither ok nor a failure at a line", r)
	}

	reason := chain.Reason(r.Reason)

	switch r.Reason {
	case "seq_gap_or_reorder":
		if r.Seq == nil || r.ExpectedSeq == nil || *r.ExpectedSeq != v.From.Seq+r.Line {
			t.Fatalf("reference result %+v has no seq and expected_seq of the position", r)
		}

		reason = chain.ReasonSeqRepeat
		if *r.Seq > *r.ExpectedSeq {
			reason = chain.ReasonSeqGap
		}
	case "not_json":
		reason = chain.ReasonParseError
	case "hash_mismatch", "prev_hash_mismatch", "payload_mismatch":
	default:
		t.Fatalf("reference reason %q has no pkg/chain reason", r.Reason)
	}

	return outcome{Seq: v.From.Seq + r.Line, Reason: reason}
}

func loadVectors(t *testing.T) map[string]vector {
	t.Helper()

	file, err := conformance.Load(os.DirFS("../../testdata/conformance"), "chain.jsonl", conformance.Placeholders{})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	out := map[string]vector{}

	for _, cv := range file.Vectors {
		var v vector
		if err := cv.Decode(&v); err != nil {
			t.Fatalf("%s: Decode: %v", cv.ID, err)
		}

		out[cv.ID] = v
	}

	if len(out) == 0 {
		t.Fatal("chain.jsonl holds no vector")
	}

	return out
}

// TestConformance runs the vectors that chain_gen.py exported from audit_ref.py (ADR 0005
// verification), including an erased payload and verification from a tombstone at seq 1000, and
// checks that pkg/chain gives the reference result of each (NFR-4.6).
func TestConformance(t *testing.T) {
	t.Parallel()

	for id, v := range loadVectors(t) {
		t.Run(id, func(t *testing.T) {
			t.Parallel()

			want, got := v.want(t), verifyLines(t, chain.AuditLog(), v.From, v.Lines)
			if got != want {
				t.Errorf("%s:\n got  %+v\n want %+v (reference %+v)", v.Name, got, want, v.Reference)
			}
		})
	}
}

// outOfScope lists the check() calls of audit_ref.py that test the export manifest, its
// signatures, the key set or the anchor: the export verifier of Control, not the chain.
func outOfScope() []string {
	return []string{
		"intact export verified only against its own embedded key set (SEC-98): not a pass",
		"one byte of the CSV changed",
		"manifest altered",
		"export re-signed with a foreign key that it carries as its own key set (SG-37): not a pass without --keyset",
		"the same re-signed export against the independent key set",
		"the same rewritten history against the anchor held by the customer",
		"anchor altered",
		"verification with a different independent key set",
	}
}

// TestReferenceChecksAccounted fails when audit_ref.py gains, loses or renames a check that is
// neither exported to chain.jsonl nor listed as out of scope, or when the export changes.
func TestReferenceChecksAccounted(t *testing.T) {
	t.Parallel()

	src, err := os.ReadFile(auditRef)
	if err != nil {
		t.Fatal(err)
	}

	var inRef []string
	for _, m := range regexp.MustCompile(`check\(\s*"([^"]+)"`).FindAllSubmatch(src, -1) {
		inRef = append(inRef, string(m[1]))
	}

	vectors := loadVectors(t)
	accounted := outOfScope()

	for _, v := range vectors {
		if v.Check != nil {
			accounted = append(accounted, *v.Check)
		}
	}

	slices.Sort(inRef)
	slices.Sort(accounted)

	if !slices.Equal(inRef, accounted) {
		t.Errorf("checks of audit_ref.py:\n %q\nexported or out of scope:\n %q", inRef, accounted)
	}

	export, err := os.ReadFile(auditExport)
	if err != nil {
		t.Fatal(err)
	}

	if got := strings.Join(vectors["AUD-01"].Lines, "\n") + "\n"; got != string(export) {
		t.Error("AUD-01 is not the example export; run testdata/conformance/chain_gen.py")
	}
}

// guardLine11Defect is the one unescaped quote in line 11 of the Guard example log, inside the
// excluded member local; guardLine11Fix escapes it.
const (
	guardLine11Defect = `\"file_path\":\"~"}"`
	guardLine11Fix    = `\"file_path\":\"~\"}"`
)

// TestGuardExampleLog verifies the 13 records of the Guard example log with local excluded and
// compares the head with chain-head.json (FR-3.16, SEC-30). Line 11 of the
// file is not JSON: the test requires exactly that defect, fixes the one byte, and then requires
// the head of chain-head.json. Once the example is corrected, the file must verify as it is.
func TestGuardExampleLog(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(guardLog)
	if err != nil {
		t.Fatal(err)
	}

	headRaw, err := os.ReadFile(guardHead)
	if err != nil {
		t.Fatal(err)
	}

	var head chain.Link
	if err := json.Unmarshal(headRaw, &head); err != nil || head.Seq != 13 {
		t.Fatalf("chain-head.json: %v, seq %d", err, head.Seq)
	}

	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if len(lines) != 13 {
		t.Fatalf("%d lines, want 13", len(lines))
	}

	full := outcome{OK: true, Records: 13, Head: head}
	firstLocal := int64(slices.IndexFunc(lines, func(l string) bool { return strings.Contains(l, `"local":`) }) + 1)
	if got := verifyLines(t, chain.EventLog(), chain.GenesisLink(), lines); got != full {
		if want := (outcome{Seq: 11, Reason: chain.ReasonParseError}); got != want {
			t.Fatalf("file as it is: got %+v, want %+v or %+v", got, full, want)
		}

		if strings.Count(lines[10], guardLine11Defect) != 1 {
			t.Fatal("line 11 does not hold the known defect exactly once")
		}

		lines[10] = strings.Replace(lines[10], guardLine11Defect, guardLine11Fix, 1)
	}

	cases := []struct {
		name string
		spec chain.Spec
		edit func(map[string]any)
		want outcome
	}{
		{"local excluded", chain.EventLog(), nil, full},
		{"local hashed", chain.Spec{}, nil, outcome{Seq: firstLocal, Reason: chain.ReasonHashMismatch}},
		{"record 2 changed in local", chain.EventLog(), func(r map[string]any) { r["local"] = "changed" }, full},
		{
			"record 2 decision changed", chain.EventLog(), func(r map[string]any) { r["decision"] = "allowed" },
			outcome{Seq: 2, Reason: chain.ReasonHashMismatch},
		},
	}

	for _, tc := range cases {
		got := lines
		if tc.edit != nil {
			got = slices.Clone(lines)
			got[1] = edit(t, got[1], tc.edit)
		}

		if o := verifyLines(t, tc.spec, chain.GenesisLink(), got); o != tc.want {
			t.Errorf("%s: got %+v, want %+v", tc.name, o, tc.want)
		}
	}
}

func edit(t *testing.T, line string, f func(map[string]any)) string {
	t.Helper()

	dec := json.NewDecoder(strings.NewReader(line))
	dec.UseNumber()

	var rec map[string]any
	if err := dec.Decode(&rec); err != nil {
		t.Fatal(err)
	}

	f(rec)

	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(rec); err != nil {
		t.Fatal(err)
	}

	return strings.TrimSuffix(buf.String(), "\n")
}

func verifyLines(t *testing.T, spec chain.Spec, from chain.Link, lines []string) outcome {
	t.Helper()

	ver, err := chain.NewVerifier(spec, from)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	for _, line := range lines {
		if _, err := ver.Verify([]byte(line)); err != nil {
			break
		}
	}

	res, err := ver.Finish()

	var f *chain.Failure

	switch {
	case err == nil:
		return outcome{OK: true, Records: res.Records, Erased: res.Erased, Head: res.Head}
	case errors.As(err, &f):
		return outcome{Seq: f.Seq, Reason: f.Reason}
	default:
		t.Fatalf("Finish: %v", err)
	}

	return outcome{}
}
