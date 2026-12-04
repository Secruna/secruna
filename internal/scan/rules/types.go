// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"bytes"
	"encoding/json"
	"errors"
)

// The types mirror the top-level structure of secruna.rule/v1
// (scan-engine §4.2) and its $defs. A rule decoded from a valid file and
// encoded again is the same canonical JSON: optional members are omitted only
// when absent, and values whose type varies (operator operands, detector
// parameters, filter values) are kept as raw JSON for the evaluator. Every
// member tagged omitempty has a zero value (false, "" or 0) that the schema
// refuses, so omitempty never drops a value of a valid rule
// (TestOmittedZeroValuesAreInvalid, TestBuiltinRoundTrip).

// Rule is one rule file.
type Rule struct {
	Schema      string      `json:"schema"` // "secruna.rule/v1"
	ID          string      `json:"id"`
	Version     int         `json:"version"`
	Title       string      `json:"title"`
	Target      string      `json:"target"`
	Priority    string      `json:"priority"`
	Release     string      `json:"release"`
	Status      string      `json:"status,omitempty"`
	ASI         []string    `json:"asi"`
	Tags        []string    `json:"tags,omitzero"`
	Confidence  string      `json:"confidence"`
	Severity    Severity    `json:"severity"`
	Description Description `json:"description"`
	Remediation string      `json:"remediation"`
	References  []Reference `json:"references"`
	Requires    *Requires   `json:"requires,omitempty"`
	Match       Match       `json:"match"`
	Report      Report      `json:"report"`
	Tests       []Test      `json:"tests,omitzero"`
}

// Severity is the default severity and its adjustments (scan-engine §4.6).
type Severity struct {
	Default      string         `json:"default"`
	Cases        []SeverityCase `json:"cases,omitzero"`
	Modifiers    []string       `json:"modifiers,omitzero"`
	ManagedScope string         `json:"managed_scope,omitempty"`
	CombinedWith []Combination  `json:"combined_with,omitzero"`
}

// SeverityCase sets severity or confidence when its condition holds.
type SeverityCase struct {
	ID         string    `json:"id"`
	When       Condition `json:"when"`
	Severity   string    `json:"severity,omitempty"`
	Confidence string    `json:"confidence,omitempty"`
	Note       *string   `json:"note,omitempty"`
}

// Combination raises or sets severity when another rule fires within a scope.
type Combination struct {
	Rule     string  `json:"rule"`
	Within   string  `json:"within"`
	Severity string  `json:"severity,omitempty"`
	Raise    int     `json:"raise,omitempty"` // 1 or 2 when present
	Note     *string `json:"note,omitempty"`
}

// Description is the text of secruna rules show, Markdown and SARIF.
type Description struct {
	Checks         string `json:"checks"`
	Rationale      string `json:"rationale"`
	FalsePositives string `json:"false_positives"`
}

// Reference is one entry of references[].
type Reference struct {
	Title string `json:"title"`
	URL   string `json:"url"`
	Kind  string `json:"kind"`
}

// Requires names the scopes, flags and inputs a rule needs.
type Requires struct {
	Scopes []string `json:"scopes,omitzero"`
	Flags  []string `json:"flags,omitzero"`
	Inputs []string `json:"inputs,omitzero"`
}

// Match is exactly one of a single selector, branches, or a detector.
type Match struct {
	*Selector

	Branches []Branch `json:"branches,omitzero"`
	Detector string   `json:"detector,omitempty"`
	Params   Raw      `json:"params,omitempty"`
}

// Selector selects subjects, binds lets and filters with a condition
// (scan-engine §4.3).
type Selector struct {
	Subject Subject              `json:"subject"`
	Let     map[string]Condition `json:"let,omitzero"`
	Where   *Condition           `json:"where,omitempty"`
}

// Branch is one named selector of match.branches.
type Branch struct {
	Name string `json:"name"`

	Selector
}

// Subject names the node kinds, a filter and the pointers iterated with each.
type Subject struct {
	Kind   OneOrMany      `json:"kind"`
	Filter map[string]Raw `json:"filter,omitzero"`
	Each   OneOrMany      `json:"each,omitzero"`
}

// Condition is all_of, any_of, none_of, a unit predicate or a predicate
// (scan-engine §4.4). Exactly one form is set in a valid rule.
type Condition struct {
	AllOf     []Condition `json:"all_of,omitzero"`
	AnyOf     []Condition `json:"any_of,omitzero"`
	NoneOf    []Condition `json:"none_of,omitzero"`
	UnitHas   *UnitQuery  `json:"unit_has,omitempty"`
	UnitLacks *UnitQuery  `json:"unit_lacks,omitempty"`

	// Operand of a predicate: exactly one of these.
	Path     *string `json:"path,omitempty"`  // "" is the subject root
	Value    *string `json:"value,omitempty"` // "" is the subject value itself
	EachKey  bool    `json:"each_key,omitempty"`
	Config   string  `json:"config,omitempty"`
	Scan     string  `json:"scan,omitempty"`
	Evidence *string `json:"evidence,omitempty"`
	Let      string  `json:"let,omitempty"`

	Transform string `json:"transform,omitempty"`
	Every     *bool  `json:"every,omitempty"`
	Capture   string `json:"capture,omitempty"`

	// Operator of a predicate: exactly one of these, raw JSON operand.
	Equals           Raw `json:"equals,omitempty"`
	NotEquals        Raw `json:"not_equals,omitempty"`
	In               Raw `json:"in,omitempty"`
	NotIn            Raw `json:"not_in,omitempty"`
	Matches          Raw `json:"matches,omitempty"`
	NotMatches       Raw `json:"not_matches,omitempty"`
	Prefix           Raw `json:"prefix,omitempty"`
	Suffix           Raw `json:"suffix,omitempty"`
	Contains         Raw `json:"contains,omitempty"`
	Glob             Raw `json:"glob,omitempty"`
	Exists           Raw `json:"exists,omitempty"`
	Type             Raw `json:"type,omitempty"`
	GT               Raw `json:"gt,omitempty"`
	GTE              Raw `json:"gte,omitempty"`
	LT               Raw `json:"lt,omitempty"`
	LTE              Raw `json:"lte,omitempty"`
	LengthGT         Raw `json:"length_gt,omitempty"`
	LengthLT         Raw `json:"length_lt,omitempty"`
	InList           Raw `json:"in_list,omitempty"`
	InConfig         Raw `json:"in_config,omitempty"`
	Secret           Raw `json:"secret,omitempty"`
	Reference        Raw `json:"reference,omitempty"`
	DangerousCommand Raw `json:"dangerous_command,omitempty"`
	URLScheme        Raw `json:"url_scheme,omitempty"`
	HostClass        Raw `json:"host_class,omitempty"`
	CommitSHA        Raw `json:"commit_sha,omitempty"`
	PathClass        Raw `json:"path_class,omitempty"`
}

// UnitQuery asks whether the unit has (or lacks) a matching subject.
type UnitQuery struct {
	Subject Subject    `json:"subject"`
	Where   *Condition `json:"where,omitempty"`
	Same    []string   `json:"same,omitzero"`
}

// Report defines the message, location, aggregation and evidence of a finding.
type Report struct {
	Message     string              `json:"message"`
	Location    string              `json:"location,omitempty"`
	Aggregate   string              `json:"aggregate,omitempty"`
	Evidence    map[string]Evidence `json:"evidence"`
	Fingerprint *Fingerprint        `json:"fingerprint,omitempty"`
}

// Evidence is one evidence field: its source, description, function and
// upload flag.
type Evidence struct {
	From        string  `json:"from"`
	Description *string `json:"description,omitempty"`
	Fn          string  `json:"fn,omitempty"`
	Upload      *bool   `json:"upload,omitempty"`
	MaxLength   int     `json:"max_length,omitempty"` // at least 8 when present
}

// Fingerprint holds the discriminator added to a finding's fingerprint.
type Fingerprint struct {
	Discriminator *string `json:"discriminator,omitempty"`
}

// Test is one co-located golden case (scan-engine §4.14).
type Test struct {
	Case        string `json:"case"`
	Kind        string `json:"kind"`
	Description string `json:"description"`
}

// Defaults that secruna.rule/v1 declares for members a rule may omit. The
// decoded types keep an omitted member absent ("" or nil), so that the round
// trip stays lossless; consumers read the effective value through the
// *OrDefault accessors. TestSchemaDefaults compares them with the schema.
const (
	DefaultStatus       = "stable"
	DefaultManagedScope = "info"
	DefaultLocation     = "value"
	DefaultAggregate    = "none"
	DefaultEvidenceFn   = "none"
)

func orDefault(v, def string) string {
	if v == "" {
		return def
	}

	return v
}

// StatusOrDefault returns the rule's status, or "stable" when it is omitted.
func (r *Rule) StatusOrDefault() string { return orDefault(r.Status, DefaultStatus) }

// ManagedScopeOrDefault returns managed_scope, or "info" when it is omitted.
func (s Severity) ManagedScopeOrDefault() string {
	return orDefault(s.ManagedScope, DefaultManagedScope)
}

// LocationOrDefault returns report.location, or "value" when it is omitted.
func (r Report) LocationOrDefault() string { return orDefault(r.Location, DefaultLocation) }

// AggregateOrDefault returns report.aggregate, or "none" when it is omitted.
func (r Report) AggregateOrDefault() string { return orDefault(r.Aggregate, DefaultAggregate) }

// FnOrDefault returns the evidence function, or "none" when it is omitted.
func (e Evidence) FnOrDefault() string { return orDefault(e.Fn, DefaultEvidenceFn) }

// UploadOrDefault returns the upload flag, false when it is omitted.
func (e Evidence) UploadOrDefault() bool { return e.Upload != nil && *e.Upload }

// EveryOrDefault returns the every flag of a predicate, false when omitted.
func (c Condition) EveryOrDefault() bool { return c.Every != nil && *c.Every }

// Raw is a JSON value kept as decoded, including null.
type Raw = json.RawMessage

// OneOrMany is a string or a list of strings; it encodes in the form it was
// decoded from.
type OneOrMany struct {
	Values []string
	List   bool
}

// IsZero reports whether the member was absent.
func (o OneOrMany) IsZero() bool { return o.Values == nil }

// MarshalJSON encodes a single value as a string and a list as an array.
func (o OneOrMany) MarshalJSON() ([]byte, error) {
	if !o.List && len(o.Values) == 1 {
		return json.Marshal(o.Values[0])
	}

	return json.Marshal(o.Values)
}

var errOneOrMany = errors.New("rules: want a string or a list of strings")

// UnmarshalJSON accepts a string or an array of strings.
func (o *OneOrMany) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) > 0 && b[0] == '[' {
		o.List = true

		if err := json.Unmarshal(b, &o.Values); err != nil || o.Values == nil {
			return errOneOrMany
		}

		return nil
	}

	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return errOneOrMany
	}

	o.Values, o.List = []string{s}, false

	return nil
}
