// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"testing"
)

const vectorFile = "../../../testdata/conformance/fingerprint/vectors.jsonl"

// vector is one line of vectors.jsonl. Its expected values were computed by
// the reference implementation docs/examples/scan/fingerprint_ref.py
// (testdata/conformance/fingerprint/gen_vectors.py).
type vector struct {
	ID            string    `json:"id"`
	RuleID        string    `json:"rule_id"`
	Path          string    `json:"path"`
	AnchorKind    string    `json:"anchor_kind"`
	Segments      []Segment `json:"segments"`
	Home          string    `json:"home"`
	Line          string    `json:"line"`
	SecretSpans   [][2]int  `json:"secret_spans"`
	Discriminator string    `json:"discriminator"`
	Occurrence    int       `json:"occurrence"`
	Unit          string    `json:"unit"`
	Canonical     string    `json:"canonical"`
	Fingerprint   string    `json:"fingerprint"`
	FindingID     string    `json:"finding_id"`
}

func loadVectors(t *testing.T) []vector {
	t.Helper()
	f, err := os.Open(vectorFile)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var out []vector
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		dec := json.NewDecoder(bytes.NewReader(sc.Bytes()))
		dec.DisallowUnknownFields()
		var v vector
		if err := dec.Decode(&v); err != nil {
			t.Fatalf("vector %d: %v", len(out)+1, err)
		}
		out = append(out, v)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// worked is the worked-example table of scan-engine §5.5, copied from the
// document: canonical JSON, fingerprint and finding id of its five rows.
var worked = [5][3]string{ //nolint:gochecknoglobals // immutable test table
	{
		`{"anchor":"key:/mcpServers/linear/env/LINEAR_API_KEY","discriminator":"","path":".mcp.json","rule_id":"SCN-501","v":1}`,
		"sha256:074586ab62478a7d2ddf4cb706036b2cf80932ab46175c87d4eb30ddaa9d349a", "f_9a9d75b556da",
	},
	{
		`{"anchor":"key:/hooks/PreToolUse/*/hooks/*","discriminator":"PreToolUse|sha256:2ab67899116a2aa9aa38b7e04cbfc4681c5dbdb87b518f8d1d2a64751ccc1f96","path":".claude/settings.json","rule_id":"SCN-101","v":1}`,
		"sha256:88f95cc242076023ec7b9aa8a5586bd034b306d6f24f8bbaa32be0ce44b5cf1d", "f_42a54f365153",
	},
	{
		`{"anchor":"line:21a1d56cd5dee535cfe3e664d672f1814c276607afd0b1f007a2609bde1946c1","discriminator":"","path":"~/.zshrc","rule_id":"SCN-702","v":1}`,
		"sha256:6a21dd097845cc44e073897f49071f170a50c54f2616a4dae9f5dba106f0486d", "f_dbc2fc9e0ef3",
	},
	{
		`{"anchor":"key:/mcpServers/linear/args/*","discriminator":"#1","path":".mcp.json","rule_id":"SCN-501","v":1}`,
		"sha256:da901a5d6736984362ef54bbc4a096dead4598df19272031dbf437b3350e715d", "f_b9e6bb77d625",
	},
	{
		`{"anchor":"unit:","discriminator":"","path":".","rule_id":"SCN-704","v":1}`,
		"sha256:5ea93d62a06245a7c7f06f1b94742fe57dfac0cc4c7cc7c21c88ecd68a91ad13", "f_9feb5afb06ea",
	},
}

// anchorOf computes the anchor of a vector from its inputs.
func anchorOf(v vector) (string, error) {
	switch v.AnchorKind {
	case "key":
		return keyAnchor(v.Segments, v.Home)
	case "line":
		return lineAnchor(v.Line, v.SecretSpans)
	case "unit":
		return anchorUnit, nil
	case "file":
		return anchorFile, nil
	}
	return "", errors.New("unknown anchor kind")
}

// TestFingerprintVectors reproduces the five rows of the worked-example table
// of scan-engine §5.5 and every line of vectors.jsonl: canonical JSON,
// fingerprint and finding id (FR-1.6).
func TestFingerprintVectors(t *testing.T) {
	t.Parallel()
	vs := loadVectors(t)
	if len(vs) < len(worked) {
		t.Fatalf("got %d vectors, want at least the %d worked examples", len(vs), len(worked))
	}
	t.Logf("vectors: %d (the first %d are the table of §5.5)", len(vs), len(worked))
	for i, v := range vs {
		t.Run(v.ID, func(t *testing.T) {
			t.Parallel()
			if i < len(worked) {
				if got := [3]string{v.Canonical, v.Fingerprint, v.FindingID}; got != worked[i] {
					t.Fatalf("vector %d is not row %d of the table of §5.5:\n got %q\nwant %q", i+1, i+1, got, worked[i])
				}
			}
			anchor, err := anchorOf(v)
			if err != nil {
				t.Fatalf("anchor: %v", err)
			}
			id := identity{RuleID: v.RuleID, Path: v.Path, Anchor: anchor, Discriminator: v.Discriminator}
			canonical, err := id.canonical(v.Occurrence)
			if err != nil {
				t.Fatalf("canonical: %v", err)
			}
			if string(canonical) != v.Canonical {
				t.Errorf("canonical JSON:\n got %s\nwant %s", canonical, v.Canonical)
			}
			fp := fingerprintOf(canonical)
			if fp != v.Fingerprint {
				t.Errorf("fingerprint = %s, want %s", fp, v.Fingerprint)
			}
			if got := findingID(v.Unit, fp); got != v.FindingID {
				t.Errorf("finding id = %s, want %s", got, v.FindingID)
			}
		})
	}
}

// TestFingerprintRefusesWhatItCannotNormalise proves the fail-closed paths:
// a string that is not known to be in NFC, and a secret span outside its
// line, give an error and no anchor or canonical object.
func TestFingerprintRefusesWhatItCannotNormalise(t *testing.T) {
	t.Parallel()
	const decomposed = "café" // e + combining acute accent: NFC would compose it
	t.Run("path", func(t *testing.T) {
		t.Parallel()
		got, err := identity{RuleID: "SCN-501", Path: decomposed + "/.mcp.json", Anchor: anchorFile}.canonical(0)
		if !errors.Is(err, ErrNotNFC) || got != nil {
			t.Errorf("canonical() = %q, %v; want nothing and ErrNotNFC", got, err)
		}
	})
	t.Run("discriminator", func(t *testing.T) {
		t.Parallel()
		got, err := identity{RuleID: "SCN-501", Path: ".mcp.json", Anchor: anchorFile, Discriminator: decomposed}.canonical(0)
		if !errors.Is(err, ErrNotNFC) || got != nil {
			t.Errorf("canonical() = %q, %v; want nothing and ErrNotNFC", got, err)
		}
	})
	t.Run("key segment", func(t *testing.T) {
		t.Parallel()
		got, err := keyAnchor([]Segment{{Name: "mcpServers"}, {Name: decomposed}}, "")
		if !errors.Is(err, ErrNotNFC) || got != "" {
			t.Errorf("keyAnchor() = %q, %v; want nothing and ErrNotNFC", got, err)
		}
	})
	t.Run("line", func(t *testing.T) {
		t.Parallel()
		got, err := lineAnchor("alias x="+decomposed, nil)
		if !errors.Is(err, ErrNotNFC) || got != "" {
			t.Errorf("lineAnchor() = %q, %v; want nothing and ErrNotNFC", got, err)
		}
	})
	t.Run("invalid UTF-8", func(t *testing.T) {
		t.Parallel()
		if got, err := lineAnchor("alias x=\xff", nil); !errors.Is(err, ErrNotNFC) || got != "" {
			t.Errorf("lineAnchor() = %q, %v; want nothing and ErrNotNFC", got, err)
		}
	})
	for name, span := range map[string][2]int{"past the end": {3, 99}, "negative": {-1, 2}, "reversed": {4, 2}} {
		t.Run("span "+name, func(t *testing.T) {
			t.Parallel()
			if got, err := lineAnchor("A=VALUE", [][2]int{span}); !errors.Is(err, errSpan) || got != "" {
				t.Errorf("lineAnchor() = %q, %v; want nothing and errSpan", got, err)
			}
		})
	}
}

// TestLineAnchorOverlappingSpans proves that overlapping or nested secret
// spans hash no byte of any secret (acceptance criterion 4): the anchor is
// the one of their union, in every order, and does not change when the
// secret is rotated.
func TestLineAnchorOverlappingSpans(t *testing.T) {
	t.Parallel()
	line := func(secret string) string { return "A=" + secret + " # tail" }
	a, b := "Qw8rTy2uIo4pAs6dFg", "Zx1cVb3nMm5lKj7hGf"
	want, err := lineAnchor(line(a), [][2]int{{2, 20}})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		spans [][2]int
	}{
		{"nested", [][2]int{{2, 20}, {5, 10}}},
		{"nested reversed", [][2]int{{5, 10}, {2, 20}}},
		{"overlapping", [][2]int{{2, 12}, {8, 20}}},
		{"overlapping three", [][2]int{{14, 20}, {2, 9}, {6, 15}}},
		{"same start", [][2]int{{2, 7}, {2, 20}}},
	}
	for _, c := range cases {
		for _, secret := range []string{a, b} {
			got, err := lineAnchor(line(secret), c.spans)
			if err != nil || got != want {
				t.Errorf("%s, secret %.2s…: lineAnchor() = %q, %v; want %q", c.name, secret, got, err, want)
			}
		}
	}
}
