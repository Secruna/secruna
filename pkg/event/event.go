// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package event

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/secruna/secruna/pkg/chain"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/secrets"
)

// SchemaName is the member "schema" of every record.
const SchemaName = "secruna.event/v1"

// ErrInvalid is wrapped by the error of a constructor, of Split and of Seal for input that does
// not give a valid record. No record is built, and the error text names members, never values.
var ErrInvalid = errors.New("event: input does not give a valid record")

// Record is one record of the local event log. A constructor leaves seq, prev_hash and hash
// empty; Seal sets them.
type Record = schema.Event

// Envelope carries what every record needs. The package reads no clock and generates nothing:
// the id and the time are the caller's.
type Envelope struct {
	// ID is the event id: "evt_" and 26 lower-case Crockford base-32 characters of a UUIDv7 (see ValidID).
	ID string
	// TS is the time of the event; it is written in UTC with milliseconds.
	TS time.Time
	// Version is the member secruna_version.
	Version string
	// ChainID and OS are written on guard.applied and on the first record of a daily file
	// (§8.2 rule 2), and on no other record. FirstOfFile marks that first record.
	ChainID, OS string
	FirstOfFile bool
	// LogDetail is the configured log.detail ("" is standard); MaxUploadDetail is the cap of the
	// membership document ("" is none). See Split.
	LogDetail, MaxUploadDetail Level
	// Secrets is the pattern set of the redaction; nil is the built-in set.
	Secrets *secrets.Set
	// UserHome is the home directory of the user, absolute: NewTamperDetected writes a finding
	// path under it with "~" (§8.4). "" leaves the paths as they are given.
	UserHome string
}

const timeLayout = "2006-01-02T15:04:05.000Z"

// begin returns a record of type typ with its envelope members, and the level of local.
// required lists pairs of a member name and its value; an empty value refuses the record.
func (e Envelope) begin(typ Type, required ...string) (Record, Level, error) {
	for i := 0; i+1 < len(required); i += 2 {
		if required[i+1] == "" {
			return Record{}, "", fmt.Errorf("%w: %s needs %s", ErrInvalid, typ, required[i])
		}
	}

	hashed, local, err := Split(e.LogDetail, e.MaxUploadDetail)
	if err != nil {
		return Record{}, "", err
	}

	if !ValidID(e.ID) || e.TS.IsZero() || e.Version == "" {
		return Record{}, "", fmt.Errorf("%w: the envelope needs an event id, a time and a version", ErrInvalid)
	}

	rec := Record{
		Schema: SchemaName, ID: e.ID, TS: e.TS.UTC().Format(timeLayout), Type: string(typ),
		SecrunaVersion: e.Version, Detail: string(hashed),
	}

	if typ == TypeApplied || e.FirstOfFile {
		if e.ChainID == "" {
			return Record{}, "", fmt.Errorf("%w: %s needs chain_id here", ErrInvalid, typ)
		}

		rec.ChainID, rec.OS = e.ChainID, e.OS
	}

	return rec, local, nil
}

// lifecycle returns a record of type typ whose payload is l.
func (e Envelope) lifecycle(typ Type, l schema.Lifecycle, required ...string) (Record, error) {
	rec, _, err := e.begin(typ, required...)
	if err != nil {
		return Record{}, err
	}

	rec.Lifecycle = &l

	return rec, nil
}

// NewDecision returns a guard.decision record: the call, the members of the decision d copied
// from secruna.decision/v1 (policy-language A.7) with would, and what the hook made of it.
func NewDecision(env Envelope, c Call, d schema.Decision, res Resolved) (Record, error) {
	rec, local, err := env.begin(TypeDecision, "client", c.Client, "native_event", c.NativeEvent, "kind", c.Kind,
		"session_mode", d.SessionMode, "session_mode_source", c.SessionModeSource, "decision", d.Decision,
		"rule_id", d.RuleID, "reason", d.Reason, "policy_hash", d.PolicyHash, "mode", d.Mode,
		"action_fingerprint", d.ActionFingerprint, "resolution", res.Resolution)
	if err != nil {
		return Record{}, err
	}

	env.describe(&rec, local, c, true)

	set := env.redactor()
	rec.SessionMode, rec.Decision, rec.Enforced, rec.Route = d.SessionMode, d.Decision, &d.Enforced, d.Route
	rec.RuleID, rec.Reason, rec.Mode = d.RuleID, limit(set, d.Reason, maxReason), d.Mode
	rec.MatchedRules = append([]schema.MatchedRule{}, d.MatchedRules...)
	rec.ExceptionID, rec.DefaultUsed, rec.PolicyHash, rec.BundleVersion = d.ExceptionID, d.DefaultUsed, d.PolicyHash, d.BundleVersion
	rec.ActionFingerprint, rec.CompileNotes = d.ActionFingerprint, d.CompileNotes
	rec.UnattendedTransform, rec.SkipNativePrompt = d.UnattendedTransform, d.SkipNativePrompt

	if d.Would != nil {
		w := *d.Would
		w.Reason = limit(set, w.Reason, 200)
		rec.Would = &w
	}

	rec.Resolution, rec.DecisionRef, rec.Approval, rec.Failure = res.Resolution, res.DecisionRef, res.Approval, res.Failure
	rec.DurationMS = &res.DurationMS

	if res.Paused {
		rec.Paused = &res.Paused
	}

	return rec, nil
}

// NewOutcome returns a guard.outcome record (FR-3.24): which call, its outcome, its duration and
// the rule the policy applies to the call. It carries no description of the tool input and no
// tool output.
func NewOutcome(env Envelope, c Call, o Outcome) (Record, error) {
	rec, local, err := env.begin(TypeOutcome, "client", c.Client, "native_event", c.NativeEvent, "kind", c.Kind,
		"outcome", o.Outcome, "action_fingerprint", o.ActionFingerprint)
	if err != nil {
		return Record{}, err
	}

	env.describe(&rec, local, c, false)
	rec.Outcome, rec.ToolDurationMS, rec.ActionFingerprint = o.Outcome, o.ToolDurationMS, o.ActionFingerprint
	rec.DecisionEventID, rec.RuleID = o.DecisionEventID, o.RuleID

	return rec, nil
}

// NewApplied returns a guard.applied record. It always carries chain_id.
func NewApplied(env Envelope, p Applied) (Record, error) {
	return env.lifecycle(TypeApplied, schema.Lifecycle{
		Clients: p.Clients, Scope: p.Scope, ManifestSHA256: p.ManifestSHA256, FilesChanged: &p.FilesChanged,
		PolicyHash: p.PolicyHash,
	}, "lifecycle.clients", strings.Join(p.Clients, ""), "lifecycle.scope", p.Scope,
		"lifecycle.manifest_sha256", p.ManifestSHA256, "lifecycle.policy_hash", p.PolicyHash)
}

// NewRemoved returns a guard.removed record.
func NewRemoved(env Envelope, p Removed) (Record, error) {
	return env.lifecycle(TypeRemoved, schema.Lifecycle{Clients: p.Clients, Scope: p.Scope, ByteIdentical: &p.ByteIdentical},
		"lifecycle.clients", strings.Join(p.Clients, ""), "lifecycle.scope", p.Scope)
}

// NewPaused returns a guard.paused record; reason is redacted.
func NewPaused(env Envelope, until time.Time, reason string) (Record, error) {
	l := schema.Lifecycle{Reason: limit(env.redactor(), reason, maxReason)}
	if !until.IsZero() {
		l.Until = until.UTC().Format(timeLayout)
	}

	return env.lifecycle(TypePaused, l, "lifecycle.until", l.Until, "lifecycle.reason", reason)
}

// NewResumed returns a guard.resumed record; endedBy is "command" or "expiry".
func NewResumed(env Envelope, endedBy string) (Record, error) {
	return env.lifecycle(TypeResumed, schema.Lifecycle{EndedBy: endedBy}, "lifecycle.ended_by", endedBy)
}

// NewTrusted returns a guard.trusted record; repoRoot is in the path form of §8.4.
func NewTrusted(env Envelope, repoRoot, policySHA256 string) (Record, error) {
	return env.trust(TypeTrusted, repoRoot, policySHA256)
}

// NewUntrusted returns a guard.untrusted record; repoRoot is in the path form of §8.4.
func NewUntrusted(env Envelope, repoRoot, policySHA256 string) (Record, error) {
	return env.trust(TypeUntrusted, repoRoot, policySHA256)
}

func (e Envelope) trust(typ Type, repoRoot, policySHA256 string) (Record, error) {
	l := schema.Lifecycle{RepoRoot: limit(e.redactor(), repoRoot, maxPath), PolicySHA256: policySHA256}

	return e.lifecycle(typ, l, "lifecycle.repo_root", repoRoot, "lifecycle.policy_sha256", policySHA256)
}

// NewGrantCreated returns a guard.grant.created record.
func NewGrantCreated(env Envelope, g Grant) (Record, error) {
	return env.grant(TypeGrantCreated, g, "action_fingerprint", g.ActionFingerprint, "rule_id", g.RuleID)
}

// NewGrantConsumed returns a guard.grant.consumed record.
func NewGrantConsumed(env Envelope, g Grant) (Record, error) { return env.grant(TypeGrantConsumed, g) }

// NewGrantExpired returns a guard.grant.expired record.
func NewGrantExpired(env Envelope, g Grant) (Record, error) { return env.grant(TypeGrantExpired, g) }

func (e Envelope) grant(typ Type, g Grant, required ...string) (Record, error) {
	l := schema.Lifecycle{DecisionRef: g.DecisionRef}
	if !g.ExpiresAt.IsZero() {
		l.GrantExpiresAt = g.ExpiresAt.UTC().Format(timeLayout)
	}

	rec, err := e.lifecycle(typ, l, append(required, "lifecycle.decision_ref", g.DecisionRef)...)
	if err != nil {
		return Record{}, err
	}

	rec.Client, rec.RuleID, rec.ActionFingerprint = g.Client, g.RuleID, g.ActionFingerprint

	return rec, nil
}

// NewExceptionAdded returns a guard.exception.added record.
func NewExceptionAdded(env Envelope, x Exception) (Record, error) {
	return env.exception(TypeExceptionAdded, x)
}

// NewExceptionRemoved returns a guard.exception.removed record.
func NewExceptionRemoved(env Envelope, x Exception) (Record, error) {
	return env.exception(TypeExceptionRemoved, x)
}

func (e Envelope) exception(typ Type, x Exception) (Record, error) {
	rec, err := e.lifecycle(typ, schema.Lifecycle{ExceptionID: x.ID, Expires: x.Expires},
		"lifecycle.exception_id", x.ID, "lifecycle.expires", x.Expires, "rule_id", x.RuleID)
	if err != nil {
		return Record{}, err
	}

	rec.RuleID = x.RuleID

	return rec, nil
}

// NewTamperDetected returns a guard.tamper.detected record. Finding paths are written in the path
// form of §8.4: one under env.UserHome with "~".
func NewTamperDetected(env Envelope, t schema.Tamper) (Record, error) {
	if len(t.Findings) == 0 {
		return Record{}, fmt.Errorf("%w: %s needs tamper.findings", ErrInvalid, TypeTamperDetected)
	}

	rec, _, err := env.begin(TypeTamperDetected)
	if err != nil {
		return Record{}, err
	}

	t.Findings = slices.Clone(t.Findings)
	for i := range t.Findings {
		t.Findings[i].Path = PathForm(env.UserHome, "", t.Findings[i].Path)
	}

	rec.Tamper = &t

	return rec, nil
}

// NewPolicyUpdated returns a guard.policy.updated record.
func NewPolicyUpdated(env Envelope, p PolicyUpdate) (Record, error) {
	l := schema.Lifecycle{PreviousPolicyHash: p.PreviousPolicyHash, PolicyHash: p.PolicyHash, Source: p.Source}
	if p.BundleVersion > 0 {
		l.BundleVersion = &p.BundleVersion
	}

	return env.lifecycle(TypePolicyUpdated, l, "lifecycle.previous_policy_hash", p.PreviousPolicyHash,
		"lifecycle.policy_hash", p.PolicyHash, "lifecycle.source", p.Source)
}

// NewBundleRejected returns a guard.bundle.rejected record; bundleVersion is written when positive.
func NewBundleRejected(env Envelope, rejection string, bundleVersion int) (Record, error) {
	l := schema.Lifecycle{Rejection: rejection}
	if bundleVersion > 0 {
		l.BundleVersion = &bundleVersion
	}

	return env.lifecycle(TypeBundleRejected, l, "lifecycle.rejection", rejection)
}

// NewSyncGap returns a guard.sync.gap record.
func NewSyncGap(env Envelope, g schema.Gap) (Record, error) {
	rec, _, err := env.begin(TypeSyncGap, "gap.reason", g.Reason)
	if err != nil {
		return Record{}, err
	}

	rec.Gap = &g

	return rec, nil
}

// NewError returns a guard.error record; the message is redacted.
func NewError(env Envelope, e schema.EventError) (Record, error) {
	rec, _, err := env.begin(TypeError, "error.code", e.Code)
	if err != nil {
		return Record{}, err
	}

	e.Message = limit(env.redactor(), e.Message, maxReason)
	rec.Error = &e

	return rec, nil
}

// Seal appends rec to the chain of a and returns the stored record: one line of canonical JSON
// without the newline, with seq, prev_hash and hash set. The hash covers the record without
// hash and without local (§8.2 rule 1; a is an appender of chain.EventLog). A record that
// carries device_id or user_id is refused (§8.2 rule 4) and the chain does not move.
func Seal(a *chain.Appender, rec Record) ([]byte, error) {
	if rec.DeviceID != "" || rec.UserID != "" {
		return nil, fmt.Errorf("%w: the device writes no device_id and no user_id", ErrInvalid)
	}

	raw, err := json.Marshal(rec)
	if err != nil {
		return nil, fmt.Errorf("event: encode the record: %w", err)
	}

	// Numbers stay as written: a float64 would round an integer above 2^53 without an error.
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	var members map[string]any
	if err := dec.Decode(&members); err != nil {
		return nil, fmt.Errorf("event: encode the record: %w", err)
	}

	line, err := a.Append(members)
	if err != nil {
		return nil, fmt.Errorf("event: seal the record: %w", err)
	}

	return line, nil
}
