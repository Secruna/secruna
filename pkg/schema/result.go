// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package schema

import "encoding/json"

// Result is the scan result secruna.scan/v1 (scan-engine §5.2, schema
// scan-v1). Members that later tasks have not modelled yet are kept as raw
// JSON, so that a result decoded and encoded again keeps them. The slices of
// required members must be non-nil when a result is written: a nil slice
// encodes as null, which the schema refuses.
type Result struct {
	Schema      string          `json:"schema"` // "secruna.scan/v1"
	Tool        json.RawMessage `json:"tool"`
	Run         json.RawMessage `json:"run"`
	Units       json.RawMessage `json:"units"`
	Inventory   json.RawMessage `json:"inventory"`
	Findings    []Finding       `json:"findings"`
	Suppressed  []Suppressed    `json:"suppressed"`
	Baselined   json.RawMessage `json:"baselined"`
	NotAssessed []NotAssessed   `json:"not_assessed"`
	Diagnostics []Diagnostic    `json:"diagnostics"`
	Coverage    json.RawMessage `json:"coverage"`
	Summary     json.RawMessage `json:"summary"`
	Assessment  json.RawMessage `json:"assessment,omitempty"` // FR-1.19
	Comparison  json.RawMessage `json:"comparison,omitempty"` // FR-2.10
	Lock        json.RawMessage `json:"lock,omitempty"`       // FR-2.4
}

// Finding is the finding record of scan-engine §5.1 (FR-1.6).
type Finding struct {
	ID               string            `json:"id"` // "f_" and 12 to 16 lowercase hexadecimal characters
	RuleID           string            `json:"rule_id"`
	RuleVersion      int               `json:"rule_version"`
	Custom           bool              `json:"custom,omitempty"`
	Severity         string            `json:"severity"`   // critical, high, medium, low, info
	Confidence       string            `json:"confidence"` // high, medium, low
	Title            string            `json:"title"`
	Message          string            `json:"message"` // at most 600 characters, already redacted
	Target           string            `json:"target"`
	ASI              []string          `json:"asi"`
	Unit             string            `json:"unit"`
	Client           string            `json:"client,omitempty"`
	Location         Location          `json:"location"`
	RelatedLocations []RelatedLocation `json:"related_locations,omitempty"` // at most 10
	Scope            string            `json:"scope"`                       // project, user, local, managed
	GitTracked       *bool             `json:"git_tracked"`                 // null when unknown
	Evidence         json.RawMessage   `json:"evidence"`                    // per rule, with severity_modifiers
	Remediation      string            `json:"remediation"`
	References       []string          `json:"references"`
	Fingerprint      string            `json:"fingerprint"` // "sha256:" and 64 hexadecimal characters
	Related          []Related         `json:"related,omitempty"`
	CountsForFailOn  *bool             `json:"counts_for_fail_on,omitempty"`
}

// Location is a place in a file (scan-engine §5.1, §5.3).
type Location struct {
	Path        string `json:"path"`
	StartLine   int    `json:"start_line,omitempty"`
	EndLine     int    `json:"end_line,omitempty"`
	StartColumn int    `json:"start_column,omitempty"`
	EndColumn   int    `json:"end_column,omitempty"`
	Key         string `json:"key,omitempty"`        // JSON pointer, TOML key or absent
	KeyFormat   string `json:"key_format,omitempty"` // json_pointer, toml_key, line
}

// RelatedLocation is another relevant place of a finding.
type RelatedLocation struct {
	Location

	Label string `json:"label,omitempty"`
}

// Related is a cross-reference to another finding.
type Related struct {
	RuleID      string `json:"rule_id"`
	Fingerprint string `json:"fingerprint"`
	Relation    string `json:"relation"` // combined_with, source_of
}

// Suppressed is a finding hidden by a suppression of the scan configuration.
type Suppressed struct {
	Finding     Finding     `json:"finding"`
	Suppression Suppression `json:"suppression"`
}

// Suppression is the entry that hid a finding.
type Suppression struct {
	Rule        string `json:"rule"`
	Path        string `json:"path,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Unit        string `json:"unit,omitempty"`
	Reason      string `json:"reason"`
	Expires     string `json:"expires,omitempty"`
	Source      string `json:"source"`
}

// NotAssessed names something the scan did not assess, and why; it is never
// counted as clean (NFR-0.10, scan-engine §5.6).
type NotAssessed struct {
	RuleID string `json:"rule_id,omitempty"`
	ASI    string `json:"asi,omitempty"`
	Unit   string `json:"unit,omitempty"`
	Path   string `json:"path,omitempty"`
	Reason string `json:"reason"` // the enum of the schema, e.g. input_unparsed
	Detail string `json:"detail,omitempty"`
}

// Diagnostic is a problem of the run itself (a file that does not parse, a
// broad suppression).
type Diagnostic struct {
	Code    string `json:"code"`
	Class   string `json:"class"` // error, warning, info
	Unit    string `json:"unit,omitempty"`
	Path    string `json:"path,omitempty"`
	Line    int    `json:"line,omitempty"`
	Column  int    `json:"column,omitempty"`
	Key     string `json:"key,omitempty"`
	RuleID  string `json:"rule_id,omitempty"`
	Message string `json:"message"` // at most 500 characters
}
