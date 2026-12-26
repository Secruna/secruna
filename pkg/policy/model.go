// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"

	yaml "go.yaml.in/yaml/v3"
)

// Layer is the authority of a document (A.2). The caller assigns it from where
// the document comes from; no key of a document can set it.
type Layer string

// The layers of A.2 and A.2.1, highest authority first. LayerSystem is the
// system file, which has org authority and may only tighten.
const (
	LayerBuiltin Layer = "builtin"
	LayerOrg     Layer = "org"
	LayerSystem  Layer = "system"
	LayerTeam    Layer = "team"
	LayerRepo    Layer = "repo"
	LayerUser    Layer = "user"
)

func (l Layer) valid() bool {
	return slices.Contains([]Layer{LayerBuiltin, LayerOrg, LayerSystem, LayerTeam, LayerRepo, LayerUser}, l)
}

// Decision is one of the three decision words (A.3.1).
type Decision string

// The decision words.
const (
	DecisionAuto    Decision = "auto"
	DecisionAsk     Decision = "ask"
	DecisionBlocked Decision = "blocked"
)

// Mode is the mode of a document or of a rule; empty when the key is absent.
type Mode string

// The modes of A.2.1.
const (
	ModeObserve Mode = "observe"
	ModeEnforce Mode = "enforce"
)

// Duration is a length of time in whole seconds. A document writes it as an
// integer or as <n>s, <n>m, <n>h (A.3.1; conventions §2).
type Duration int64

// Ranges and defaults of the ask options (A.3.1), in seconds. Parse does not
// enforce the ranges: Check does, with POL-E015. The schema is stricter for a
// hold: it refuses 0, so the shortest hold a document can state is one second.
const (
	MinTimeout              Duration = 60
	MaxTimeout              Duration = 14400
	DefaultTimeout          Duration = 1800
	MinHold                 Duration = 0
	MaxHold                 Duration = 110
	DefaultHold             Duration = 90
	MinGrantValidity        Duration = 60
	MaxGrantValidity        Duration = 900
	DefaultGrantValidity    Duration = 900 // interactive sessions
	UnattendedGrantValidity Duration = 300 // unattended sessions
)

var errModel = errors.New("policy: value does not fit the model")

// strict decodes b into v and refuses a member that v does not model.
func strict(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	dec.UseNumber()

	return dec.Decode(v)
}

// UnmarshalJSON accepts an integer (seconds) or a string with the unit s, m or h.
func (d *Duration) UnmarshalJSON(b []byte) error {
	s, unit := strings.Trim(string(b), `"`), int64(1)
	if s != "" && len(s) != len(b) { // the string form ends in its unit
		unit = map[byte]int64{'s': 1, 'm': 60, 'h': 3600}[s[len(s)-1]]
		s = s[:len(s)-1]
	}

	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || unit == 0 || n < 0 || n > 1<<40 {
		return errModel
	}

	*d = Duration(n * unit)

	return nil
}

// oneOrMore decodes a value written as one T or as a list of T.
func oneOrMore[T any](b []byte) ([]T, error) {
	var one T
	if err := json.Unmarshal(b, &one); err == nil {
		return []T{one}, nil
	}

	var many []T
	if err := json.Unmarshal(b, &many); err != nil {
		return nil, errModel
	}

	return many, nil
}

// OneOrMore is a matcher value written as one string or as a list of strings.
type OneOrMore []string

// UnmarshalJSON accepts a string or a list of strings.
func (o *OneOrMore) UnmarshalJSON(b []byte) (err error) {
	*o, err = oneOrMore[string](b)

	return err
}

// Ports is the port matcher: one port or a list of ports.
type Ports []int

// UnmarshalJSON accepts an integer or a list of integers.
func (p *Ports) UnmarshalJSON(b []byte) (err error) {
	*p, err = oneOrMore[int](b)

	return err
}

// SecretsInArgs is the secrets_in_args matcher: the word any, or pattern names.
type SecretsInArgs struct {
	Any      bool
	Patterns []string
}

// UnmarshalJSON accepts "any" or a list of pattern names.
func (s *SecretsInArgs) UnmarshalJSON(b []byte) error {
	if s.Any = string(b) == `"any"`; s.Any {
		return nil
	}

	return json.Unmarshal(b, &s.Patterns)
}

// Then is the decision of a rule in one of the five forms of A.3.1. The zero
// value has no decision; it is never auto.
type Then struct {
	Decision         Decision
	SkipNativePrompt bool       // form { auto: { skip_native_prompt: true } }
	Ask              AskOptions // options of the form { ask: { … } }; zero for the other forms
}

// AskOptions are the options of an ask (A.3.1). A nil duration is absent and
// takes its default at evaluation; an empty Approvers is the route self.
type AskOptions struct {
	Approvers         string    `json:"approvers"`
	Timeout           *Duration `json:"timeout"`
	Hold              *Duration `json:"hold"`
	TwoPerson         bool      `json:"two_person"`
	AllowSelfApproval bool      `json:"allow_self_approval"`
	OnUnreachable     string    `json:"on_unreachable"` // deny, ask_self
	Context           string    `json:"context"`        // minimal, redacted, full
	IncludeDiff       bool      `json:"include_diff"`
	GrantValidity     *Duration `json:"grant_validity"`
}

// thenForm is the object form of then.
type thenForm struct {
	Ask  *AskOptions `json:"ask"`
	Auto *struct {
		SkipNativePrompt bool `json:"skip_native_prompt"`
	} `json:"auto"`
}

// UnmarshalJSON accepts a decision word, { ask: { … } } or { auto: { … } }.
func (t *Then) UnmarshalJSON(b []byte) error {
	var word Decision
	if json.Unmarshal(b, &word) == nil {
		if word != DecisionAuto && word != DecisionAsk && word != DecisionBlocked {
			return errModel
		}
		*t = Then{Decision: word}
		return nil
	}

	var form thenForm
	if err := strict(b, &form); err != nil {
		return errModel
	}

	switch {
	case form.Ask != nil && form.Auto == nil:
		*t = Then{Decision: DecisionAsk, Ask: *form.Ask}
	case form.Auto != nil && form.Ask == nil:
		*t = Then{Decision: DecisionAuto, SkipNativePrompt: form.Auto.SkipNativePrompt}
	default:
		return errModel
	}

	return nil
}

// Document is one parsed and schema-valid policy document (A.2.1). An absent
// key keeps its zero value: defaults are applied when layers are merged.
type Document struct {
	File  string `json:"-"` // the name the caller gave, used in messages
	Layer Layer  `json:"-"` // assigned by the caller, never read from the document

	Version                int                 `json:"version"`
	Name                   string              `json:"name"`
	Owner                  string              `json:"owner"`
	Description            string              `json:"description"`
	ChangeComment          string              `json:"change_comment"`
	Mode                   Mode                `json:"mode"`
	AppliesTo              *AppliesTo          `json:"applies_to"`
	Settings               *Settings           `json:"settings"`
	Native                 *Native             `json:"native"`
	Scopes                 map[string][]string `json:"scopes"`
	Hosts                  map[string][]string `json:"hosts"`
	Secrets                *Secrets            `json:"secrets"`
	Classify               []ClassifyEntry     `json:"classify"`
	ClassifyScope          *ClassifyScope      `json:"classify_scope"`
	AllowClassifyDowngrade []ClassifyDowngrade `json:"allow_classify_downgrade"`
	MCP                    *MCP                `json:"mcp"`
	Defaults               *Defaults           `json:"defaults"`
	Rules                  []Rule              `json:"rules"`
	Unattended             *Unattended         `json:"unattended"`
	Time                   *Time               `json:"time"`
	Exceptions             []Exception         `json:"exceptions"`
	Tests                  []Test              `json:"tests"`

	root *yaml.Node // the source tree; Position reads lines and columns from it
}

// AppliesTo selects the members and repositories of a team overlay (A.2.2).
type AppliesTo struct {
	Teams []string `json:"teams"`
	Repos []string `json:"repos"`
}

// Settings is the settings block; nil means the key is absent.
type Settings struct {
	OnError                 string `json:"on_error"` // block, allow
	AllowPause              *bool  `json:"allow_pause"`
	PauseCooldown           *bool  `json:"pause_cooldown"`
	AllowAgentIntrospection *bool  `json:"allow_agent_introspection"`
}

// Native is the native block of opt-in client locks (Part B).
type Native struct {
	LockBypassModes  *bool `json:"lock_bypass_modes"`
	ManagedHooksOnly *bool `json:"managed_hooks_only"`
}

// Secrets configures secret detection.
type Secrets struct {
	Disable []string       `json:"disable"`
	Custom  []CustomSecret `json:"custom"`
	Allow   []string       `json:"allow"`
}

// CustomSecret is one custom secret pattern.
type CustomSecret struct {
	Name       string `json:"name"`
	Regex      string `json:"regex"`
	MinLength  *int   `json:"min_length"`
	EntropyMin *int   `json:"entropy_min"` // hundredths of a bit per character
}

// ClassifyEntry is one classification entry of the policy.
type ClassifyEntry struct {
	Program    OneOrMore `json:"program"`
	Subcommand OneOrMore `json:"subcommand"`
	ArgsMatch  []string  `json:"args_match"`
	Class      string    `json:"class"`
	Tags       []string  `json:"tags"`
}

// ClassifyDowngrade permits lower layers to lower a built-in class.
type ClassifyDowngrade struct {
	Entry string  `json:"entry"`
	By    []Layer `json:"by"`
}

// ClassifyScope widens or narrows what counts as read and local.
type ClassifyScope struct {
	ReadRoots []string `json:"read_roots"`
	Writable  []string `json:"writable"`
	ReadOnly  []string `json:"read_only"`
}

// MCP is the MCP registry (A.4.4).
type MCP struct {
	Unlisted Decision             `json:"unlisted"`
	Servers  map[string]MCPServer `json:"servers"`
}

// MCPServer is one registry entry.
type MCPServer struct {
	Identity string          `json:"identity"` // launch_id pin
	Default  *Then           `json:"default"`
	Tools    map[string]Then `json:"tools"`
}

// Defaults are the default decisions (A.4.3); an empty Decision is absent.
type Defaults struct {
	Shell     *ShellDefaults `json:"shell"`
	FileRead  *PathDefaults  `json:"file_read"`
	FileWrite *PathDefaults  `json:"file_write"`
	NetFetch  Decision       `json:"net_fetch"`
	Subagent  Decision       `json:"subagent"`
	Other     Decision       `json:"other"`
}

// ShellDefaults are the defaults per shell class.
type ShellDefaults struct {
	Read     Decision `json:"read"`
	Local    Decision `json:"local"`
	Publish  Decision `json:"publish"`
	Outbound Decision `json:"outbound"`
	Unknown  Decision `json:"unknown"`
}

// PathDefaults are the defaults of file reads or file writes.
type PathDefaults struct {
	InWorkspace Decision `json:"in_workspace"`
	Elsewhere   Decision `json:"elsewhere"`
}

// Unattended holds the overrides for unattended sessions.
type Unattended struct {
	Defaults *Defaults      `json:"defaults"`
	MCP      *UnattendedMCP `json:"mcp"`
	Rules    []Rule         `json:"rules"`
}

// UnattendedMCP is unattended.mcp: only the decision for unlisted servers.
type UnattendedMCP struct {
	Unlisted Decision `json:"unlisted"`
}

// Time holds the zone, the freezes and the windows of a document.
type Time struct {
	Zone    string            `json:"zone"`
	Freezes []Freeze          `json:"freezes"`
	Windows map[string]Window `json:"windows"`
}

// Freeze is a named period, in wall-clock time of the document's zone.
type Freeze struct {
	Name string `json:"name"`
	From string `json:"from"`
	To   string `json:"to"`
}

// Window is a named weekly window.
type Window struct {
	Weekdays []string `json:"weekdays"`
	Hours    string   `json:"hours"`
}

// Rule is one rule (A.3). Title and Description name the rule for a person (A.3.3); they
// change no decision.
type Rule struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	When        When     `json:"when"`
	Then        Then     `json:"then"`
	Reason      string   `json:"reason"`
	AgentHint   string   `json:"agent_hint"`
	Mode        Mode     `json:"mode"`
	Final       bool     `json:"final"`
	RelaxableBy []Layer  `json:"relaxable_by"`
	Relaxes     string   `json:"relaxes"`
	Tags        []string `json:"tags"`
	References  []string `json:"references"`
}

// Exception is one exception (A.5.4).
type Exception struct {
	ID           string `json:"id"`
	Relaxes      string `json:"relaxes"`
	RelaxesLayer string `json:"relaxes_layer"`
	When         When   `json:"when"`
	Then         Then   `json:"then"`
	Reason       string `json:"reason"`
	Ticket       string `json:"ticket"`
	GrantedBy    string `json:"granted_by"`
	GrantedAt    string `json:"granted_at"`
	Expires      string `json:"expires"`
}

// When holds the matchers of a rule (A.3.2); an absent matcher is nil or empty.
type When struct {
	Kind          OneOrMore       `json:"kind"`
	Client        OneOrMore       `json:"client"`
	NativeTool    OneOrMore       `json:"native_tool"`
	Class         OneOrMore       `json:"class"`
	Tags          []string        `json:"tags"`
	TagsAny       []string        `json:"tags_any"`
	TagsNone      []string        `json:"tags_none"`
	Program       OneOrMore       `json:"program"`
	Subcommand    OneOrMore       `json:"subcommand"`
	ArgsMatch     []string        `json:"args_match"`
	ArgsMatchNone []string        `json:"args_match_none"`
	CommandExact  OneOrMore       `json:"command_exact"`
	CommandRegex  string          `json:"command_regex"`
	PathIn        OneOrMore       `json:"path_in"`
	PathAnyIn     OneOrMore       `json:"path_any_in"`
	PathOp        string          `json:"path_op"`
	PathNotIn     OneOrMore       `json:"path_not_in"`
	PathGlob      []string        `json:"path_glob"`
	FileExists    *bool           `json:"file_exists"`
	HostIn        OneOrMore       `json:"host_in"`
	HostAnyIn     OneOrMore       `json:"host_any_in"`
	HostNotIn     OneOrMore       `json:"host_not_in"`
	Scheme        OneOrMore       `json:"scheme"`
	Port          Ports           `json:"port"`
	SecretsInArgs *SecretsInArgs  `json:"secrets_in_args"`
	MCP           *MCPMatcher     `json:"mcp"`
	Session       *SessionMatcher `json:"session"`
	Time          *TimeMatcher    `json:"time"`
	Repo          []string        `json:"repo"`
	Branch        []string        `json:"branch"`
}

// MCPMatcher is the mcp matcher. ArgEquals values are string, bool or json.Number.
type MCPMatcher struct {
	Server     OneOrMore         `json:"server"`
	Tool       OneOrMore         `json:"tool"`
	ArgPresent []string          `json:"arg_present"`
	ArgEquals  map[string]any    `json:"arg_equals"`
	ArgMatches map[string]string `json:"arg_matches"`
}

// SessionMatcher is the session matcher.
type SessionMatcher struct {
	Mode                 string    `json:"mode"`
	ClientPermissionMode OneOrMore `json:"client_permission_mode"`
}

// TimeMatcher is the time matcher.
type TimeMatcher struct {
	InFreeze OneOrMore `json:"in_freeze"`
	Within   OneOrMore `json:"within"`
	Outside  OneOrMore `json:"outside"`
}

// Test is one embedded test (A.8).
type Test struct {
	Name           string     `json:"name"`
	Action         TestAction `json:"action"`
	Session        string     `json:"session"`
	Client         string     `json:"client"`
	PermissionMode string     `json:"permission_mode"`
	At             string     `json:"at"`
	Repo           string     `json:"repo"`
	Branch         string     `json:"branch"`
	Teams          []string   `json:"teams"`
	Cwd            string     `json:"cwd"`
	Expect         Expect     `json:"expect"`
}

// TestAction is the action of an embedded test.
type TestAction struct {
	Shell    string         `json:"shell"`
	Read     string         `json:"read"`
	Write    string         `json:"write"`
	Exists   *bool          `json:"exists"`
	MCP      string         `json:"mcp"`
	Args     map[string]any `json:"args"`
	Identity string         `json:"identity"`
	Fetch    string         `json:"fetch"`
	Tool     string         `json:"tool"`
}

// Expect is the expectation of an embedded test: a then form (Then is set) or
// the fields of a decision record.
type Expect struct {
	Then *Then `json:"-"`

	Decision Decision `json:"decision"`
	Route    string   `json:"route"`
	Rule     string   `json:"rule"`
	Enforced *bool    `json:"enforced"`
}

// UnmarshalJSON accepts a then form or { decision, route, rule, enforced }.
func (e *Expect) UnmarshalJSON(b []byte) error {
	type record Expect // without this method
	var rec record
	if strict(b, &rec) == nil && rec.Decision != "" {
		*e = Expect(rec)
		return nil
	}

	*e = Expect{Then: new(Then)}

	return e.Then.UnmarshalJSON(b)
}
