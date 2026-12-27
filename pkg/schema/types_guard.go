// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package schema

import "encoding/json"

// Encoding conventions of the Guard records, so that a decoded
// record encodes again without loss:
//   - a member the schema requires is a plain field; a required slice must be
//     non-nil when written (a nil slice encodes as null, which the schema refuses);
//   - an optional string is omitted when empty;
//   - an optional boolean or integer whose zero value is meaningful is a pointer;
//   - an optional slice is omitted when nil and written as [] when empty (omitzero);
//   - an optional object is a pointer.
//
// Two things are lost when a record is decoded and encoded again: an optional
// string that is present and empty, and a member the type does not model. So a
// hash or a signature is checked over the bytes that were read, never over a
// record that was encoded again.

// Decision is the decision record secruna.decision/v1 (policy-language A.7,
// FR-3.8, schema decision-v1).
type Decision struct {
	Schema              string        `json:"schema"`   // "secruna.decision/v1"
	Decision            string        `json:"decision"` // auto, ask, blocked
	Enforced            bool          `json:"enforced"`
	Mode                string        `json:"mode"`            // observe, enforce
	Route               string        `json:"route,omitempty"` // self, approvers:<group>; required for ask
	Ask                 *AskOptions   `json:"ask,omitempty"`   // required for an approver route
	SkipNativePrompt    *bool         `json:"skip_native_prompt,omitempty"`
	RuleID              string        `json:"rule_id"`
	Reason              string        `json:"reason"`               // one sentence, at most 200 characters
	AgentHint           string        `json:"agent_hint,omitempty"` // the deciding rule's agent_hint (guard-runtime §3.2)
	Would               *Would        `json:"would,omitempty"`
	MatchedRules        []MatchedRule `json:"matched_rules"`
	ExceptionID         string        `json:"exception_id,omitempty"`
	DefaultUsed         string        `json:"default_used,omitempty"`
	UnattendedTransform *bool         `json:"unattended_transform,omitempty"`
	PolicyHash          string        `json:"policy_hash"` // "sha256:" and 64 hexadecimal characters
	BundleVersion       *int          `json:"bundle_version,omitempty"`
	SessionMode         string        `json:"session_mode"` // interactive, unattended
	ActionFingerprint   string        `json:"action_fingerprint"`
	CompileNotes        []string      `json:"compile_notes,omitzero"`
}

// AskOptions are the resolved options of an ask decision.
type AskOptions struct {
	TimeoutS          int    `json:"timeout_s"`
	HoldS             int    `json:"hold_s"`
	TwoPerson         bool   `json:"two_person"`
	AllowSelfApproval bool   `json:"allow_self_approval"`
	OnUnreachable     string `json:"on_unreachable"` // deny, ask_self
	Context           string `json:"context"`        // minimal, redacted, full
	IncludeDiff       bool   `json:"include_diff"`
	GrantValidS       *int   `json:"grant_valid_s,omitempty"`
}

// Would is the stricter decision that observed policy elements would have made.
type Would struct {
	Decision string `json:"decision"`
	Route    string `json:"route,omitempty"`
	RuleID   string `json:"rule_id"`
	Reason   string `json:"reason,omitempty"` // required in a decision record
}

// MatchedRule is one rule that matched, with what became of it.
type MatchedRule struct {
	RuleID    string `json:"rule_id"`
	Layer     string `json:"layer"`    // builtin, org, team, repo, user, system
	Decision  string `json:"decision"` // auto, ask(self), ask(approvers:<g>), blocked
	Mode      string `json:"mode,omitempty"`
	Status    string `json:"status"` // applied, shadowed, relaxed, rejected_relaxation, observe_only
	RelaxedBy string `json:"relaxed_by,omitempty"`
}

// Event is one record of the local event log secruna.event/v1
// (guard-runtime, FR-3.16, schema event-v1). It is an open record: a
// reader ignores members it does not know.
type Event struct {
	Schema              string         `json:"schema"` // "secruna.event/v1"
	ID                  string         `json:"id"`
	Seq                 int64          `json:"seq"`
	PrevHash            string         `json:"prev_hash"`
	Hash                string         `json:"hash"`
	TS                  string         `json:"ts"` // UTC, milliseconds, "Z"
	Type                string         `json:"type"`
	ChainID             string         `json:"chain_id,omitempty"`
	SecrunaVersion      string         `json:"secruna_version"`
	OS                  string         `json:"os,omitempty"`
	Detail              string         `json:"detail"` // minimal, standard
	DeviceID            string         `json:"device_id,omitempty"`
	UserID              string         `json:"user_id,omitempty"`
	Client              string         `json:"client,omitempty"`
	ClientVersion       string         `json:"client_version,omitempty"`
	NativeEvent         string         `json:"native_event,omitempty"`
	NativeTool          string         `json:"native_tool,omitempty"`
	ToolUseID           string         `json:"tool_use_id,omitempty"`
	Kind                string         `json:"kind,omitempty"`
	SessionID           string         `json:"session_id,omitempty"`
	SessionMode         string         `json:"session_mode,omitempty"`
	SessionModeSource   string         `json:"session_mode_source,omitempty"`
	ClientPermission    string         `json:"client_permission_mode,omitempty"`
	CWD                 string         `json:"cwd,omitempty"`
	Repo                *Repo          `json:"repo,omitempty"`
	Shell               *EventShell    `json:"shell,omitempty"`
	Summary             string         `json:"summary,omitempty"`
	SummaryTruncated    *bool          `json:"summary_truncated,omitempty"`
	Paths               []string       `json:"paths,omitzero"`
	PathsUnresolved     *int           `json:"paths_unresolved,omitempty"`
	Hosts               []string       `json:"hosts,omitzero"`
	MCP                 *EventMCP      `json:"mcp,omitempty"`
	Secrets             []EventSecret  `json:"secrets,omitzero"`
	Decision            string         `json:"decision,omitempty"`
	Enforced            *bool          `json:"enforced,omitempty"`
	Route               string         `json:"route,omitempty"`
	RuleID              string         `json:"rule_id,omitempty"`
	Reason              string         `json:"reason,omitempty"`
	MatchedRules        []MatchedRule  `json:"matched_rules,omitzero"`
	ExceptionID         string         `json:"exception_id,omitempty"`
	DefaultUsed         string         `json:"default_used,omitempty"`
	PolicyHash          string         `json:"policy_hash,omitempty"`
	BundleVersion       *int           `json:"bundle_version,omitempty"`
	Mode                string         `json:"mode,omitempty"`
	Paused              *bool          `json:"paused,omitempty"`
	ActionFingerprint   string         `json:"action_fingerprint,omitempty"`
	CompileNotes        []string       `json:"compile_notes,omitzero"`
	Resolution          string         `json:"resolution,omitempty"`
	DecisionRef         string         `json:"decision_ref,omitempty"`
	Approval            *Approval      `json:"approval,omitempty"`
	Failure             *Failure       `json:"failure,omitempty"`
	DurationMS          *int64         `json:"duration_ms,omitempty"`
	Outcome             string         `json:"outcome,omitempty"`
	ToolDurationMS      *int64         `json:"tool_duration_ms,omitempty"`
	DecisionEventID     string         `json:"decision_event_id,omitempty"`
	Lifecycle           *Lifecycle     `json:"lifecycle,omitempty"`
	Tamper              *Tamper        `json:"tamper,omitempty"`
	Gap                 *Gap           `json:"gap,omitempty"`
	Error               *EventError    `json:"error,omitempty"`
	Local               *EventLocal    `json:"local,omitempty"` // excluded from the hash, never uploaded
	Would               *Would         `json:"would,omitempty"`
	UnattendedTransform *bool          `json:"unattended_transform,omitempty"`
	SkipNativePrompt    *bool          `json:"skip_native_prompt,omitempty"`
	Mismatch            *InputMismatch `json:"mismatch,omitempty"`
}

// Repo is the repository of an event or an action.
type Repo struct {
	Remote string `json:"remote"`
	Root   string `json:"root,omitempty"`
	Branch string `json:"branch,omitempty"`
}

// EventShell is the logged classification of a shell command.
type EventShell struct {
	Class      string   `json:"class,omitempty"`
	Tags       []string `json:"tags,omitzero"`
	Program    string   `json:"program,omitempty"`
	Subcommand string   `json:"subcommand,omitempty"`
	Programs   []string `json:"programs,omitzero"`
	Dialect    string   `json:"dialect,omitempty"`
}

// EventMCP is the logged part of an MCP call.
type EventMCP struct {
	Server           string   `json:"server,omitempty"`
	ServerIdentity   string   `json:"server_identity,omitempty"`
	IdentityMismatch *bool    `json:"identity_mismatch,omitempty"`
	Tool             string   `json:"tool,omitempty"`
	ArgKeys          []string `json:"arg_keys,omitzero"`
}

// EventSecret is the logged part of a Secret: it has no fingerprint, so that a
// record cannot carry one.
type EventSecret struct {
	Pattern string `json:"pattern"`
	Where   string `json:"where"`
}

// Secret names a credential-shaped value of an action by pattern and location,
// never by value.
type Secret struct {
	Pattern     string `json:"pattern"`
	Where       string `json:"where"`
	Fingerprint string `json:"fingerprint,omitempty"` // never logged; see EventSecret
}

// Approval is the state of an approver request.
type Approval struct {
	RequestID          string   `json:"request_id"`
	DisplayID          string   `json:"display_id,omitempty"`
	Group              string   `json:"group,omitempty"`
	State              string   `json:"state,omitempty"`
	ExpiresAt          string   `json:"expires_at,omitempty"`
	ChangedBindings    []string `json:"changed_bindings,omitzero"`
	FingerprintVersion int      `json:"fingerprint_version,omitempty"` // 1 or 2
}

// Failure is the cause of a fail-closed or fail-open decision.
type Failure struct {
	Kind string `json:"kind"`
	Code string `json:"code,omitempty"`
}

// Lifecycle is the payload of the lifecycle event types.
type Lifecycle struct {
	Clients            []string `json:"clients,omitzero"`
	Scope              string   `json:"scope,omitempty"`
	ManifestSHA256     string   `json:"manifest_sha256,omitempty"`
	FilesChanged       *int     `json:"files_changed,omitempty"`
	ByteIdentical      *bool    `json:"byte_identical,omitempty"`
	Until              string   `json:"until,omitempty"`
	Reason             string   `json:"reason,omitempty"`
	EndedBy            string   `json:"ended_by,omitempty"`
	RepoRoot           string   `json:"repo_root,omitempty"`
	PolicySHA256       string   `json:"policy_sha256,omitempty"`
	DecisionRef        string   `json:"decision_ref,omitempty"`
	GrantExpiresAt     string   `json:"grant_expires_at,omitempty"`
	ExceptionID        string   `json:"exception_id,omitempty"`
	Expires            string   `json:"expires,omitempty"`
	PreviousPolicyHash string   `json:"previous_policy_hash,omitempty"`
	PolicyHash         string   `json:"policy_hash,omitempty"`
	BundleVersion      *int     `json:"bundle_version,omitempty"`
	Source             string   `json:"source,omitempty"`
	Rejection          string   `json:"rejection,omitempty"`
}

// Tamper is the payload of guard.tamper.detected.
type Tamper struct {
	Trigger  string          `json:"trigger,omitempty"`
	Findings []TamperFinding `json:"findings"`
}

// TamperFinding is one changed, removed or unreadable Guard file or setting.
type TamperFinding struct {
	Client string `json:"client"`
	Path   string `json:"path"`
	Key    string `json:"key,omitempty"`
	State  string `json:"state"`
}

// Gap is the payload of guard.sync.gap: records that were never uploaded.
type Gap struct {
	FromSeq  int64  `json:"from_seq"`
	ToSeq    int64  `json:"to_seq"`
	Count    int64  `json:"count"`
	Bytes    *int64 `json:"bytes,omitempty"`
	LastHash string `json:"last_hash,omitempty"`
	Reason   string `json:"reason"`
}

// EventError is the payload of guard.error.
type EventError struct {
	Code           string `json:"code"`
	Message        string `json:"message,omitempty"`
	BytesDiscarded *int64 `json:"bytes_discarded,omitempty"`
}

// EventLocal holds the local-only members of an event.
type EventLocal struct {
	Level            string    `json:"level,omitempty"` // standard, full
	Summary          string    `json:"summary,omitempty"`
	SummaryTruncated *bool     `json:"summary_truncated,omitempty"`
	Paths            []string  `json:"paths,omitzero"`
	PathsUnresolved  *int      `json:"paths_unresolved,omitempty"`
	Hosts            []string  `json:"hosts,omitzero"`
	CWD              string    `json:"cwd,omitempty"`
	RepoRoot         string    `json:"repo_root,omitempty"`
	Branch           string    `json:"branch,omitempty"`
	ArgKeys          []string  `json:"arg_keys,omitzero"`
	ArgsRedacted     string    `json:"args_redacted,omitempty"`
	ArgsTruncated    *bool     `json:"args_truncated,omitempty"`
	PathsAbs         *PathsAbs `json:"paths_abs,omitempty"`
}

// PathsAbs holds the absolute forms of the path members (SG-33).
type PathsAbs struct {
	CWD      string   `json:"cwd,omitempty"`
	RepoRoot string   `json:"repo_root,omitempty"`
	Paths    []string `json:"paths,omitzero"`
}

// InputMismatch is the payload of guard.input_mismatch.
type InputMismatch struct {
	DecisionEventID      string `json:"decision_event_id"`
	EvaluatedFingerprint string `json:"evaluated_fingerprint"`
	ExecutedFingerprint  string `json:"executed_fingerprint"`
}

// Keyset is the public key set secruna.keyset/v1 (policy-language C.4,
// schema keyset-v1).
type Keyset struct {
	Schema   string `json:"schema"` // "secruna.keyset/v1"
	OrgID    string `json:"org_id,omitempty"`
	IssuedAt string `json:"issued_at,omitempty"`
	Note     string `json:"note,omitempty"`
	Keys     []Key  `json:"keys"` // 1 to 16
}

// Key is one public key of a key set.
type Key struct {
	KID       string `json:"kid"`
	Alg       string `json:"alg"`        // ed25519, ecdsa-p256-sha256
	Purpose   string `json:"purpose"`    // bundle, audit, feed, licence
	PublicKey string `json:"public_key"` // base64
	NotBefore string `json:"not_before"`
	NotAfter  string `json:"not_after"`
	RevokedAt string `json:"revoked_at,omitempty"`
}

// Action is the normalised tool call secruna.action/v1 that the policy
// evaluates (guard-classification, schema action-v1).
type Action struct {
	Schema          string       `json:"schema"` // "secruna.action/v1"
	Client          string       `json:"client"`
	ClientVersion   string       `json:"client_version,omitempty"`
	NativeEvent     string       `json:"native_event"`
	NativeTool      string       `json:"native_tool"`
	ToolUseID       string       `json:"tool_use_id,omitempty"`
	Kind            string       `json:"kind"`
	Session         Session      `json:"session"`
	CWD             string       `json:"cwd"`
	Repo            Repo         `json:"repo"`
	WorkspaceRoots  []string     `json:"workspace_roots"`
	Shell           *ActionShell `json:"shell,omitempty"`
	Paths           []PathRef    `json:"paths"`
	PathsUnresolved bool         `json:"paths_unresolved"`
	Hosts           []HostRef    `json:"hosts"`
	MCP             *ActionMCP   `json:"mcp,omitempty"`
	Fetch           *Fetch       `json:"fetch,omitempty"`
	Subagent        *Subagent    `json:"subagent,omitempty"`
	Secrets         []Secret     `json:"secrets"`
	Time            *ActionTime  `json:"time,omitempty"`
	Identity        *Identity    `json:"identity,omitempty"`
	InputSHA256     string       `json:"input_sha256"`
	Fingerprint     string       `json:"fingerprint"`
	Bindings        *Bindings    `json:"bindings,omitempty"`
	FingerprintV2   string       `json:"fingerprint_v2,omitempty"`
}

// Session is the client session of an action.
type Session struct {
	ID               string `json:"id,omitempty"`
	Mode             string `json:"mode"`
	ModeSource       string `json:"mode_source"`
	ClientPermission string `json:"client_permission_mode,omitempty"`
	AgentType        string `json:"agent_type,omitempty"`
}

// ActionShell is the parsed and classified shell command of an action.
type ActionShell struct {
	Command    string    `json:"command"` // memory and explain only
	Truncated  *bool     `json:"truncated,omitempty"`
	Dialect    string    `json:"dialect"`
	ParseError string    `json:"parse_error,omitempty"`
	Class      string    `json:"class"`
	Tags       []string  `json:"tags"`
	Segments   []Segment `json:"segments"`
	Programs   []string  `json:"programs,omitzero"`
}

// Segment is one simple command of a shell command line.
type Segment struct {
	Program    string    `json:"program"`
	Subcommand string    `json:"subcommand,omitempty"`
	Class      string    `json:"class"`
	Tags       []string  `json:"tags"`
	Rule       string    `json:"rule,omitempty"`
	CWD        string    `json:"cwd"`
	Wrappers   []string  `json:"wrappers,omitzero"`
	Depth      *int      `json:"depth,omitempty"`
	Paths      []PathRef `json:"paths,omitzero"`
	Hosts      []HostRef `json:"hosts,omitzero"`
}

// PathRef is a path an action reads or writes.
type PathRef struct {
	Path            string `json:"path"`
	Op              string `json:"op"` // read, write
	Source          string `json:"source"`
	Exists          *bool  `json:"exists,omitempty"`
	SymlinkResolved *bool  `json:"symlink_resolved,omitempty"`
	ArgPointer      string `json:"arg_pointer,omitempty"`
	OperandRole     string `json:"operand_role,omitempty"`
}

// HostRef is a network destination of an action.
type HostRef struct {
	Host   string `json:"host"`
	Scheme string `json:"scheme,omitempty"`
	Port   int    `json:"port,omitempty"` // 1 to 65535
	Source string `json:"source,omitempty"`
}

// ActionMCP is the MCP call of an action.
type ActionMCP struct {
	Server         string          `json:"server"`
	ServerIdentity string          `json:"server_identity,omitempty"`
	IdentitySource string          `json:"identity_source,omitempty"`
	ServerSource   string          `json:"server_source,omitempty"`
	Tool           string          `json:"tool"`
	ArgKeys        []string        `json:"arg_keys"`
	Args           json.RawMessage `json:"args,omitempty"` // memory and explain only; never logged
}

// Fetch is the web fetch or search of an action.
type Fetch struct {
	URL    string `json:"url"`
	Method string `json:"method,omitempty"`
	Query  string `json:"query,omitempty"`
}

// Subagent is the subagent start of an action.
type Subagent struct {
	Type string `json:"type,omitempty"`
}

// ActionTime is the local time of an action, for time conditions.
type ActionTime struct {
	Local        string `json:"local"`
	Weekday      string `json:"weekday"`
	UTCOffsetMin int    `json:"utc_offset_min"`
}

// Identity is the enrolled user and device of an action.
type Identity struct {
	UserID   string   `json:"user_id,omitempty"`
	DeviceID string   `json:"device_id,omitempty"`
	Teams    []string `json:"teams,omitzero"`
}

// Bindings are the content bindings of fingerprint version 2 (SG-32).
type Bindings struct {
	GitHead      string        `json:"git.head,omitempty"`
	GitRemoteURL string        `json:"git.remote_url,omitempty"`
	FileSHA256   []FileBinding `json:"file.sha256,omitzero"`
	FileUnbound  *bool         `json:"file.unbound,omitempty"`
	EnvSHA256    string        `json:"env.sha256,omitempty"`
	MCPLaunchID  string        `json:"mcp.launch_id,omitempty"`
	MCPToolHash  string        `json:"mcp.tool_hash,omitempty"`
}

// FileBinding is the content hash of one bound file.
type FileBinding struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}
