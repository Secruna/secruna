// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package event

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/schema"
)

// maxOverhead is the bound of NFR-0.16 and guard-runtime §8.2 rule 5, in bytes per event.
const maxOverhead = 200

// envelopeMembers are the members that §8.2 rule 5 names as what a line carries beyond its
// record fields; they count as overhead.
func envelopeMembers() []string {
	return []string{"schema", "seq", "type", "secruna_version", "detail"}
}

// headerMembers are written once per daily file and on guard.applied (§8.2 rule 2): on such a
// line they are per-file overhead, reported apart; on any other line they are per-event overhead.
func headerMembers() []string { return []string{"chain_id", "os"} }

// recordFields returns the record fields: the top-level members that event-v1.schema.json (§8.2,
// which details the record of ux §2.6) declares, without the envelope and header members. A
// member the schema does not declare is not a field: it counts as overhead in full.
func recordFields(t *testing.T) map[string]bool {
	t.Helper()

	src, ok := schema.Source(schema.EventV1)
	if !ok {
		t.Fatal("event-v1 schema not embedded")
	}

	var s struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if err := json.Unmarshal(src, &s); err != nil {
		t.Fatalf("decode event-v1: %v", err)
	}

	fields := make(map[string]bool, len(s.Properties))
	for name := range s.Properties {
		if !slices.Contains(envelopeMembers(), name) && !slices.Contains(headerMembers(), name) {
			fields[name] = true
		}
	}

	if len(fields) < 40 || !fields["summary"] || fields["schema"] {
		t.Fatalf("event-v1 declares an unexpected member set (%d fields)", len(fields))
	}

	return fields
}

// storedLine is one line of a log without its newline. header tells whether §8.2 rule 2 allows
// chain_id and os on it (guard.applied, or the first record of a daily file); the test knows it
// from how the record was built, never from the line.
type storedLine struct {
	b      []byte
	header bool
}

// overhead returns what the line, with its newline, carries beyond its record fields: perEvent
// is the envelope members, the braces, commas and whitespace, any member the schema does not
// declare, and chain_id and os where rule 2 does not allow them; header is chain_id and os with
// their commas where rule 2 allows them.
func overhead(line storedLine, fields map[string]bool) (perEvent, header int, err error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(line.b, &members); err != nil {
		return 0, 0, fmt.Errorf("not one JSON object: %w", err)
	}

	fieldBytes := 0

	for name, value := range members {
		size := len(strconv.Quote(name)) + 1 + len(value)

		switch {
		case fields[name]:
			fieldBytes += size
		case line.header && slices.Contains(headerMembers(), name):
			header += size + 1
		}
	}

	return len(line.b) + 1 - fieldBytes - header, header, nil
}

// overheadReport is what checkOverhead found in a corpus.
type overheadReport struct {
	most, mostLine, mostHeader, mostStrict int
	problems                               []string
}

// checkOverhead measures every line and reports a line above maxOverhead, a line that carries
// chain_id or os where rule 2 does not allow them, and a line that is not one JSON object.
func checkOverhead(lines []storedLine, fields map[string]bool) overheadReport {
	var rep overheadReport

	for i, line := range lines {
		perEvent, header, err := overhead(line, fields)
		if err != nil {
			rep.problems = append(rep.problems, fmt.Sprintf("line %d: %v", i+1, err))

			continue
		}

		if perEvent > rep.most {
			rep.most, rep.mostLine = perEvent, i+1
		}

		rep.mostHeader, rep.mostStrict = max(rep.mostHeader, header), max(rep.mostStrict, perEvent+header)

		if perEvent > maxOverhead {
			rep.problems = append(rep.problems, fmt.Sprintf("line %d carries %d bytes of overhead, more than %d: %s", i+1, perEvent, maxOverhead, line.b))
		}

		if !line.header && (bytes.Contains(line.b, []byte(`"chain_id":`)) || bytes.Contains(line.b, []byte(`"os":`))) {
			rep.problems = append(rep.problems, fmt.Sprintf("line %d carries chain_id or os, which §8.2 rule 2 allows only on guard.applied and the first record of a file", i+1))
		}
	}

	return rep
}

// literalReading returns the largest overhead under the literal wording of NFR-0.16: the line
// minus only the values of the members that the ux §2.6 table lists. It is printed, not
// asserted: the design example itself is above 200 bytes by it.
func literalReading(lines []storedLine) int {
	listed := strings.Fields("id ts prev_hash hash client client_version session_id session_mode " +
		"client_permission_mode kind native_tool shell summary paths hosts mcp secrets decision enforced " +
		"rule_id matched_rules reason resolution policy_hash exception_id repo branch user device duration_ms")
	most := 0

	for _, line := range lines {
		var members map[string]json.RawMessage
		if json.Unmarshal(line.b, &members) != nil {
			continue
		}

		n := len(line.b) + 1
		for _, name := range listed {
			n -= len(members[name])
		}

		most = max(most, n)
	}

	return most
}

// linesOf marks the first line of one daily file as the one that may carry the header.
func linesOf(lines [][]byte) []storedLine {
	out := make([]storedLine, len(lines))
	for i, b := range lines {
		out[i] = storedLine{b: b, header: i == 0}
	}

	return out
}

// generatedLines returns stored lines of every event type at every level pair (the constructors
// of builders), and of generated decision and outcome records.
func generatedLines(t *testing.T) []storedLine {
	t.Helper()

	var (
		records []Record
		header  []bool
	)

	for _, typ := range Types() {
		for _, lv := range levelPairs() {
			for _, first := range []bool{false, true} {
				env := testEnv(lv[0], lv[1])
				env.FirstOfFile = first
				records = append(records, must(t)(builders()[typ](env)))
				header = append(header, first || typ == TypeApplied)
			}
		}
	}

	r := rand.New(rand.NewPCG(226, 3)) //nolint:gosec // G404: deterministic test generator, not a secret
	for i := range 200 {
		generated, _, first := genRecords(t, r, levelPair(i), func() string { return genText(r, r.IntN(60)) })
		records = append(records, generated...)
		header = append(header, first, first)
	}

	sealed := sealAll(t, records)
	out := make([]storedLine, len(sealed))

	for i := range sealed {
		out[i] = storedLine{b: sealed[i], header: header[i]}
	}

	return out
}

// TestOverheadPerEvent is NFR-0.16: on the example corpus, on its
// regenerated records and on generated records of every type and level, a stored line carries at
// most 200 bytes beyond its record fields, and chain_id and os only where rule 2 allows them.
// The maximum observed is printed.
func TestOverheadPerEvent(t *testing.T) {
	t.Parallel()

	fields := recordFields(t)
	corpora := []struct {
		name  string
		lines []storedLine
	}{
		{"example corpus", linesOf(exampleLines(t))},
		{"regenerated example", linesOf(sealAll(t, goldenRecords(t)))},
		{"generated records", generatedLines(t)},
	}

	overall, header, strict, literal := 0, 0, 0, 0

	for _, c := range corpora {
		rep := checkOverhead(c.lines, fields)
		for _, p := range rep.problems {
			t.Errorf("%s: %s", c.name, p)
		}

		overall, header, strict = max(overall, rep.most), max(header, rep.mostHeader), max(strict, rep.mostStrict)
		literal = max(literal, literalReading(c.lines))

		t.Logf("%s: %d lines, maximum overhead %d bytes (line %d)", c.name, len(c.lines), rep.most, rep.mostLine)
	}

	t.Logf("maximum overhead observed: %d bytes (limit %d)", overall, maxOverhead)
	t.Logf("for information: per-file header (chain_id, os) at most %d bytes; with it, at most %d bytes", header, strict)
	t.Logf("for information: line minus only the values of the ux.md §2.6 members: at most %d bytes", literal)
}

// TestOverheadNegativeControl is the test of the test: a writer that indents or pads its lines,
// adds a member the schema does not declare, grows an envelope member, or writes chain_id and os
// on every line is reported; and overhead counts exactly the envelope of a known line.
func TestOverheadNegativeControl(t *testing.T) {
	t.Parallel()

	fields := recordFields(t)
	sealed := sealAll(t, goldenRecords(t))
	line := sealed[1]

	var indented bytes.Buffer
	if err := json.Indent(&indented, line, "", "  "); err != nil {
		t.Fatalf("indent: %v", err)
	}

	member := func(m string) []byte {
		return append(bytes.TrimSuffix(bytes.Clone(line), []byte("}")), []byte(","+m+"}")...)
	}

	broken := []struct {
		name string
		line storedLine
	}{
		{"indented", storedLine{b: indented.Bytes()}},
		{"padded with spaces", storedLine{b: member(`"reason":"x"` + strings.Repeat(" ", 120))}},
		{"undeclared member", storedLine{b: member(`"x_padding":"` + strings.Repeat("x", 100) + `"`)}},
		{"grown envelope", storedLine{b: bytes.Replace(line, []byte(`"0.1.0"`), []byte(`"0.1.0+`+strings.Repeat("b", 100)+`"`), 1)}},
		{"header on a later line", storedLine{b: member(`"chain_id":"` + testChainID + `","os":"darwin"`)}},
		{"first line marked later", storedLine{b: sealed[0]}},
		{"torn line", storedLine{b: []byte(`{"schema":`)}},
	}

	for _, c := range broken {
		if rep := checkOverhead([]storedLine{c.line}, fields); len(rep.problems) == 0 {
			t.Errorf("%s: not reported (overhead %d)", c.name, rep.most)
		}
	}

	// The envelope of record 2: {"schema":"secruna.event/v1","seq":2,"type":"guard.decision",
	// "secruna_version":"0.1.0","detail":"standard"} is 107 bytes with its braces; every other
	// member is a declared field, so the line adds one comma per member and the newline.
	var members map[string]json.RawMessage
	if err := json.Unmarshal(line, &members); err != nil {
		t.Fatalf("decode: %v", err)
	}

	want := 107 + (len(members) - 5) + 1
	if n, h, err := overhead(storedLine{b: line}, fields); err != nil || n != want || h != 0 {
		t.Errorf("overhead of record 2 = %d, %d, %v; want %d, 0 (%d members)", n, h, err, want, len(members))
	}

	// Record 1 carries the header: chain_id and os with their commas are per-file overhead.
	h0 := len(`"chain_id":"`+testChainID+`",`) + len(`"os":"darwin",`)
	if _, h, err := overhead(storedLine{b: sealed[0], header: true}, fields); err != nil || h != h0 {
		t.Errorf("header of record 1 = %d, %v; want %d", h, err, h0)
	}
}
