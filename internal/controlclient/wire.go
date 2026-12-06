// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
)

// Request is a closed device request. Only this package can implement it.
// Callers supply already redacted records with paths in upload form (§14.4).
type Request interface {
	wire() ([]byte, error)
	matches(string) bool
}

func marshalWire(value any) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil || len(raw) > 1<<20 {
		return nil, errors.New("controlclient: invalid or oversized request")
	}
	return raw, nil
}

// ProjectEvent strips only local-only data, refusing unknown members at every
// level, including Control-owned device_id and user_id. The caller must recheck
// redaction and path form before constructing a batch.
func ProjectEvent(record []byte) (UploadEvent, error) {
	var out UploadEvent
	if len(record) > 1<<20 || !boundedJSON(record, 32) {
		return out, errors.New("controlclient: event limits exceeded")
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(record, &fields) != nil || fields == nil {
		return out, errors.New("controlclient: invalid event")
	}
	delete(fields, "local")
	raw, err := json.Marshal(fields)
	if err != nil {
		return out, errors.New("controlclient: invalid event")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&out) != nil || !validEventDetail(out) {
		return UploadEvent{}, errors.New("controlclient: invalid upload event")
	}
	encoded, err := json.Marshal(out)
	if err != nil || !bytes.Equal(encodedJSON(encoded), encodedJSON(raw)) {
		return UploadEvent{}, errors.New("controlclient: event projection changes hashed fields")
	}
	return out, nil
}

// encoding/json sorts map keys, permitting a semantic comparison without changing
// number precision in the record whose hash was already committed locally.
func encodedJSON(raw []byte) []byte {
	var fields any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if decoder.Decode(&fields) != nil {
		return nil
	}
	out, _ := json.Marshal(fields)
	return out
}

func validEventDetail(r UploadEvent) bool {
	if r.Detail == "standard" {
		return true
	}
	return r.Detail == "minimal" && r.Summary == nil && r.SummaryTruncated == nil && r.Paths == nil && r.PathsUnresolved == nil && r.Hosts == nil && r.CWD == nil && (r.Repo == nil || (r.Repo.Root == nil && r.Repo.Branch == nil)) && (r.MCP == nil || r.MCP.ArgKeys == nil)
}

func (e EventUpload) wire() ([]byte, error) {
	if len(e.Records)+len(e.Skipped) == 0 || len(e.Records) > 500 || len(e.Skipped) > 500 {
		return nil, errors.New("controlclient: invalid event batch size")
	}
	for _, r := range e.Records {
		if !validEventDetail(r) {
			return nil, errors.New("controlclient: invalid event detail")
		}
	}
	return marshalWire(e)
}
func (EventUpload) matches(path string) bool { return path == "/v1/device/events" }
func (s DeviceState) wire() ([]byte, error) {
	switch s.SyncTimer {
	case "installed", "declined", "unavailable", "missing":
		return marshalWire(s)
	default:
		return nil, errors.New("controlclient: invalid sync timer")
	}
}
func (DeviceState) matches(path string) bool { return path == "/v1/device/state" }

// Bindings carries only fingerprint-v2 content identities (Guard Runtime §14.6).
type Bindings struct {
	GitHead      string        `json:"git.head,omitempty"`
	GitRemoteURL string        `json:"git.remote_url,omitempty"`
	FileSHA256   []FileBinding `json:"file.sha256,omitempty"`
	FileUnbound  bool          `json:"file.unbound,omitempty"`
	EnvSHA256    string        `json:"env.sha256,omitempty"`
	MCPLaunchID  string        `json:"mcp.launch_id,omitempty"`
	MCPToolHash  string        `json:"mcp.tool_hash,omitempty"`
}

// FileBinding contains a repository-relative path and its digest.
type FileBinding struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// ApprovalUpload is the closed request of Guard Runtime §14.6. Construct it from
// the deciding rule: full context and diff content require that rule's opt-in.
type ApprovalUpload struct {
	ActionFingerprint  string   `json:"action_fingerprint"`
	FingerprintVersion int64    `json:"fingerprint_version"`
	Bindings           Bindings `json:"bindings"`
	BindingsDisplay    struct {
		Commit   string   `json:"commit,omitempty"`
		Remote   string   `json:"remote,omitempty"`
		Files    []string `json:"files"`
		EnvNames []string `json:"env_names"`
	} `json:"bindings_display"`
	RuleID            string `json:"rule_id"`
	RouteGroup        string `json:"route_group"`
	PolicyHash        string `json:"policy_hash"`
	BundleVersion     int64  `json:"bundle_version"`
	Reason            string `json:"reason"`
	TimeoutS          int64  `json:"timeout_s"`
	HoldS             int64  `json:"hold_s"`
	GrantValidS       int64  `json:"grant_valid_s"`
	TwoPerson         bool   `json:"two_person"`
	AllowSelfApproval bool   `json:"allow_self_approval"`
	Session           struct {
		Mode                 string `json:"mode"`
		Client               string `json:"client"`
		ClientVersion        string `json:"client_version"`
		ClientPermissionMode string `json:"client_permission_mode"`
		SessionID            string `json:"session_id"`
	} `json:"session"`
	Action struct {
		Kind       string `json:"kind"`
		NativeTool string `json:"native_tool"`
		Summary    string `json:"summary,omitempty"`
		Shell      *struct {
			Class      string   `json:"class"`
			Tags       []string `json:"tags"`
			Program    string   `json:"program"`
			Subcommand string   `json:"subcommand"`
		} `json:"shell,omitempty"`
		Paths []string `json:"paths,omitempty"`
		Hosts []string `json:"hosts,omitempty"`
		Repo  *struct {
			Remote string `json:"remote"`
			Branch string `json:"branch"`
		} `json:"repo,omitempty"`
		MCP *struct {
			Server         string   `json:"server"`
			ServerIdentity string   `json:"server_identity"`
			Tool           string   `json:"tool"`
			ArgKeys        []string `json:"arg_keys"`
		} `json:"mcp,omitempty"`
	} `json:"action"`
	Context struct {
		Level        string `json:"level"`
		ArgsRedacted string `json:"args_redacted,omitempty"`
		Diff         *struct {
			Stat struct {
				Files      int64 `json:"files"`
				Insertions int64 `json:"insertions"`
				Deletions  int64 `json:"deletions"`
			} `json:"stat"`
			Hunks string `json:"hunks,omitempty"`
		} `json:"diff,omitempty"`
	} `json:"context"`
	LocalEventID string `json:"local_event_id"`
	// IncludeDiff is local authorisation from the rule, never a wire field.
	IncludeDiff bool `json:"-"`
}

func (a ApprovalUpload) wire() ([]byte, error) {
	if a.Context.Level != "minimal" && a.Context.Level != "redacted" && a.Context.Level != "full" {
		return nil, errors.New("controlclient: invalid approval context")
	}
	if (a.Context.Level != "full" && a.Context.ArgsRedacted != "") || len(a.Context.ArgsRedacted) > 16<<10 || len([]rune(a.Action.Summary)) > 512 {
		return nil, errors.New("controlclient: approval context exceeds rule")
	}
	if a.Context.Level == "minimal" && (a.Action.Summary != "" || len(a.Action.Paths) > 0 || len(a.Action.Hosts) > 0) {
		return nil, errors.New("controlclient: minimal approval includes context")
	}
	// A stat (counts only) may accompany any file_write (§14.6); hunks need the rule's opt-in.
	if a.Context.Diff != nil && a.Action.Kind != "file_write" {
		return nil, errors.New("controlclient: diff outside a file write")
	}
	if a.Context.Diff != nil && a.Context.Diff.Hunks != "" {
		h := a.Context.Diff.Hunks
		if !a.IncludeDiff || len(h) > 64<<10 || strings.Count(strings.TrimSuffix(h, "\n"), "\n") >= 60 {
			return nil, errors.New("controlclient: diff exceeds rule")
		}
	}
	return marshalWire(a)
}
func (ApprovalUpload) matches(path string) bool { return path == "/v1/device/approvals" }

// ApprovalConsume is the closed grant consumption request (§14.6).
type ApprovalConsume struct {
	ActionFingerprint  string `json:"action_fingerprint"`
	FingerprintVersion int64  `json:"fingerprint_version"`
	BindingsSHA256     string `json:"bindings_sha256"`
	RuleID             string `json:"rule_id"`
	LocalEventID       string `json:"local_event_id"`
}

func (a ApprovalConsume) wire() ([]byte, error)  { return marshalWire(a) }
func (ApprovalConsume) matches(path string) bool { return approvalPath(path, "/consume") }

// ApprovalCancel is the closed cancellation request (§14.6).
type ApprovalCancel struct {
	Reason string `json:"reason"`
}

func (a ApprovalCancel) wire() ([]byte, error) {
	if a.Reason != "superseded" && a.Reason != "device_logout" {
		return nil, errors.New("controlclient: invalid cancellation reason")
	}
	return marshalWire(a)
}
func (ApprovalCancel) matches(path string) bool { return approvalPath(path, "/cancel") }
