// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
)

// corpusRow is one vector of the shared secret corpus. Want is the redacted text that the corpus
// states and Secrets are the values it marks, so neither depends on the detector under test.
type corpusRow struct {
	ID, Raw, Want string
	Secrets       []corpusSecret
}

type corpusSecret struct {
	Start int
	Value string
}

// redactionToken matches a replacement token in the redacted text of a corpus row.
var redactionToken = regexp.MustCompile(`\[REDACTED:[A-Za-z0-9_.:-]+\]`)

// parseCorpusRow reads one vector. A row whose labels are absent or contradict each other is an
// error: an unusable label must not turn a secret into a skipped row.
func parseCorpusRow(line []byte) (corpusRow, error) {
	var v struct {
		ID       string   `json:"id"`
		Parts    []string `json:"parts"`
		Expect   []string `json:"expect"`
		Redacted *string  `json:"redacted"`
	}
	if err := json.Unmarshal(line, &v); err != nil {
		return corpusRow{}, fmt.Errorf("decode corpus row: %w", err)
	}
	raw := strings.Join(v.Parts, "")
	row := corpusRow{ID: v.ID, Raw: raw, Want: raw}
	if v.ID == "" || raw == "" || v.Expect == nil {
		return row, fmt.Errorf("row %q: id, parts and expect are required", v.ID)
	}
	if v.Redacted == nil {
		if len(v.Expect) > 0 {
			return row, fmt.Errorf("row %s: expects a finding but has no redacted text", v.ID)
		}
		return row, nil
	}
	row.Want = *v.Redacted
	// The text around the tokens is unchanged, so what stands in place of a token is the secret.
	literals := redactionToken.Split(row.Want, -1)
	for i := range literals {
		literals[i] = regexp.QuoteMeta(literals[i])
	}
	aligned, err := regexp.Compile(`(?s)^` + strings.Join(literals, `(.+?)`) + `$`)
	if err != nil {
		return row, fmt.Errorf("row %s: align redacted text: %w", v.ID, err)
	}
	spans := aligned.FindStringSubmatchIndex(raw)
	if len(spans) < 4 {
		return row, fmt.Errorf("row %s: redacted text marks no secret of the input", v.ID)
	}
	for i := 2; i < len(spans); i += 2 {
		row.Secrets = append(row.Secrets, corpusSecret{Start: spans[i], Value: raw[spans[i]:spans[i+1]]})
	}
	return row, nil
}

// loadCorpus returns every vector of the shared secret corpus.
func loadCorpus(t *testing.T) []corpusRow {
	t.Helper()
	data, err := os.ReadFile("../../testdata/conformance/secrets.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSpace(data), []byte("\n"))
	if !bytes.Contains(lines[0], []byte(`"provenance"`)) {
		t.Fatal("corpus has no provenance header")
	}
	rows := make([]corpusRow, 0, len(lines))
	for _, line := range lines[1:] {
		row, err := parseCorpusRow(line)
		if err != nil {
			t.Fatal(err)
		}
		rows = append(rows, row)
	}
	return rows
}

// TestCorpusLabels proves that a corpus row cannot lose its secret without an error.
func TestCorpusLabels(t *testing.T) {
	row, err := parseCorpusRow([]byte(`{"id":"A","parts":["key ","val","ue; end"],"expect":[],"redacted":"key [REDACTED:x]; end"}`))
	if err != nil || len(row.Secrets) != 1 || row.Secrets[0] != (corpusSecret{Start: 4, Value: "value"}) {
		t.Fatalf("labelled secret not found: %+v, %v", row, err)
	}
	for _, line := range []string{
		`{"parts":["value"],"expect":[]}`,
		`{"id":"A","expect":[]}`,
		`{"id":"A","parts":["value"]}`,
		`{"id":"A","parts":["value"],"expect":["x"]}`,
		`{"id":"A","parts":["value"],"expect":["x"],"redacted":"value"}`,
		`{"id":"A","parts":["value"],"expect":["x"],"redacted":"other [REDACTED:x]"}`,
	} {
		if _, err := parseCorpusRow([]byte(line)); err == nil {
			t.Errorf("accepted %s", line)
		}
	}
}
