// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package event

import (
	"fmt"
	"strings"
	"time"

	"github.com/secruna/secruna/pkg/schema"
)

// Type is the member "type" of a record: an event type of guard-runtime §8.3.
type Type string

// The event types of guard-runtime §8.3.
const (
	// TypeInputMismatch is a tamper-class event (guard-runtime §4 rule 7).
	TypeInputMismatch    Type = "guard.input_mismatch"
	TypeDecision         Type = "guard.decision"
	TypeOutcome          Type = "guard.outcome"
	TypeApplied          Type = "guard.applied"
	TypeRemoved          Type = "guard.removed"
	TypePaused           Type = "guard.paused"
	TypeResumed          Type = "guard.resumed"
	TypeTrusted          Type = "guard.trusted"
	TypeUntrusted        Type = "guard.untrusted"
	TypeGrantCreated     Type = "guard.grant.created"
	TypeGrantConsumed    Type = "guard.grant.consumed"
	TypeGrantExpired     Type = "guard.grant.expired"
	TypeExceptionAdded   Type = "guard.exception.added"
	TypeExceptionRemoved Type = "guard.exception.removed"
	TypeTamperDetected   Type = "guard.tamper.detected"
	TypePolicyUpdated    Type = "guard.policy.updated"
	TypeBundleRejected   Type = "guard.bundle.rejected"
	TypeSyncGap          Type = "guard.sync.gap"
	TypeError            Type = "guard.error"
)

// Types returns the event types of §8.3 in the order of its table.
func Types() []Type {
	return []Type{
		TypeDecision, TypeOutcome, TypeApplied, TypeRemoved, TypePaused, TypeResumed, TypeTrusted, TypeUntrusted,
		TypeGrantCreated, TypeGrantConsumed, TypeGrantExpired, TypeExceptionAdded, TypeExceptionRemoved,
		TypeTamperDetected, TypePolicyUpdated, TypeBundleRejected, TypeSyncGap, TypeError, TypeInputMismatch,
	}
}

// Class is the handling class of an event type.
type Class string

// The classes of an event type.
const (
	// ClassUnknown is the class of a type Guard does not know.
	ClassUnknown Class = "unknown"
	// ClassNone is the class of a known type that needs no special handling.
	ClassNone Class = "none"
	// ClassTamper marks a sign that Guard was bypassed or changed (§4 rule 7, §10.4).
	ClassTamper Class = "tamper"
)

// Class returns the class of t: ClassTamper for guard.tamper.detected and guard.input_mismatch,
// ClassUnknown for a type that is not in Types.
func (t Type) Class() Class {
	if t == TypeTamperDetected || t == TypeInputMismatch {
		return ClassTamper
	}
	for _, known := range Types() {
		if t == known {
			return ClassNone
		}
	}
	return ClassUnknown
}

// ImmediateSync reports whether a record of type t is uploaded at once instead of in the
// next batch (§2.6 rule 6). Every tamper-class type is, and so is an unknown type (fail closed).
func (t Type) ImmediateSync() bool {
	if t == TypePaused || t == TypeRemoved || t == TypeTrusted || t == TypeExceptionAdded {
		return true
	}
	c := t.Class()
	return c == ClassTamper || c == ClassUnknown
}

// Call describes the tool call of a decision or outcome record, before redaction: the
// constructors redact it (redaction point R2, guard-runtime §7) and write the member groups
// that the detail level allows (§8.4). Paths are given in the path form of §8.4 (relative to the
// repository root, "~" for the home directory, otherwise absolute); PathsAbs holds their
// absolute forms.
type Call struct {
	// Members of every level.
	Client, ClientVersion, NativeEvent, NativeTool, ToolUseID, Kind string
	SessionID, SessionModeSource, ClientPermissionMode              string
	// SessionMode is written on an outcome record; a decision record takes the session mode of
	// its decision.
	SessionMode string
	Shell       *schema.EventShell
	// MCP carries the server and the tool; its ArgKeys are of the standard level.
	MCP *schema.EventMCP
	// Secrets names the secrets found by pattern and location; a fingerprint is dropped.
	Secrets    []schema.Secret
	RepoRemote string

	// Members of the standard level.
	// Summary is the command line, "mcp <server>.<tool> {<keys>}" or "write <path>", not yet redacted.
	Summary                   string
	Paths                     []string
	PathsUnresolved           int
	Hosts                     []string
	CWD, RepoRoot, RepoBranch string
	PathsAbs                  *schema.PathsAbs

	// Args is the JSON text of the tool input, not yet redacted; it is used at the full level only.
	Args string
}

// Resolved holds the members of a decision record that the hook adds to the decision.
type Resolved struct {
	Resolution  string // required
	DecisionRef string
	Approval    *schema.Approval
	Failure     *schema.Failure
	Paused      bool
	DurationMS  int64
}

// Outcome is the payload of guard.outcome (FR-3.24): the outcome and the duration, never tool output.
type Outcome struct {
	Outcome           string // success, failure, interrupted, unknown
	ToolDurationMS    *int64 // when the client reports it
	ActionFingerprint string
	DecisionEventID   string
	// RuleID names the rule the policy applies to the call (NFR-0.11); empty only for a caller
	// that has no policy, and then omitted.
	RuleID string
}

// Applied is the payload of guard.applied.
type Applied struct {
	Clients        []string
	Scope          string
	ManifestSHA256 string
	FilesChanged   int
	PolicyHash     string
}

// Removed is the payload of guard.removed.
type Removed struct {
	Clients       []string
	Scope         string
	ByteIdentical bool
}

// Grant is the payload of the guard.grant.* types. DecisionRef is required; guard.grant.created
// also requires ActionFingerprint and RuleID.
type Grant struct {
	DecisionRef, ActionFingerprint, RuleID, Client string
	ExpiresAt                                      time.Time // zero: not written
}

// Exception is the payload of guard.exception.added and guard.exception.removed.
type Exception struct {
	ID, Expires, RuleID string
}

// PolicyUpdate is the payload of guard.policy.updated. BundleVersion is written when positive
// (an enrolled device).
type PolicyUpdate struct {
	PreviousPolicyHash, PolicyHash string
	BundleVersion                  int
	Source                         string // local, control
}

// NewInputMismatch builds the tamper event for a changed post-execution fingerprint (SEC-39).
// Only identifiers and hashes are recorded; neither tool input nor output is accepted.
func NewInputMismatch(env Envelope, client, nativeTool string, mismatch schema.InputMismatch) (Record, error) {
	if client != "claude-code" && client != "cursor" && client != "codex" {
		return Record{}, fmt.Errorf("%w: mismatch needs a known client", ErrInvalid)
	}
	id := mismatch.DecisionEventID
	if len(id) != 30 || !strings.HasPrefix(id, "evt_") || strings.Trim(id[4:], "0123456789abcdefghjkmnpqrstvwxyz") != "" {
		return Record{}, fmt.Errorf("%w: mismatch needs a decision event id", ErrInvalid)
	}
	for _, fp := range []string{mismatch.EvaluatedFingerprint, mismatch.ExecutedFingerprint} {
		if len(fp) != 71 || !strings.HasPrefix(fp, "sha256:") || strings.Trim(fp[7:], "0123456789abcdef") != "" {
			return Record{}, fmt.Errorf("%w: mismatch needs fingerprints", ErrInvalid)
		}
	}
	if mismatch.EvaluatedFingerprint == mismatch.ExecutedFingerprint {
		return Record{}, fmt.Errorf("%w: mismatch fingerprints are equal", ErrInvalid)
	}
	rec, _, err := env.begin(TypeInputMismatch, "client", client, "native_tool", nativeTool)
	if err != nil {
		return Record{}, err
	}
	rec.Client, rec.NativeTool = client, limit(env.redactor(), nativeTool, 256)
	rec.Mismatch = &mismatch
	return rec, nil
}
