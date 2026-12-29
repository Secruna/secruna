// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package doctor

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/secruna/secruna/internal/guard/eventlog"
)

// The hook states of guard status (guard-runtime §13.1).
const (
	HookOK            = "ok"
	HookMissing       = "missing"
	HookModified      = "modified"
	HookBinaryMissing = "binary_missing"
	HookTrustPending  = "trust_pending"
	HookManagedOnly   = "blocked_by_managed_hooks_only"
	HookDiscarded     = "discarded_by_managed_precedence"
	HookNotInstalled  = "not_installed"
	HookNotSupported  = "not_supported"
)

const (
	statusSchema  = "secruna.guard-status/v1"
	zeroDigest    = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	stampLayout   = "2006-01-02T15:04:05.000Z07:00"
	maxLogFiles   = 400      // daily files status reads (more than the longest retention)
	maxLogFile    = 64 << 20 // bytes of one daily file status reads
	maxLogLine    = 1 << 20
	maxLastError  = 500 // characters of policy.last_error in the status schema
	untestedGap   = "untested_version"
	trustGap      = "trust_pending"
	hooksDisabled = "hooks_disabled"
	verifyFailed  = "failed"
	verifyNotRun  = "not_run"
)

// isDigest reports whether s is "sha256:" and 64 lower-case hex digits. A function, not a
// package-level regexp: no initialiser work on the hook's binary graph (guard-runtime §2.1 rule 3).
func isDigest(s string) bool {
	hex, ok := strings.CutPrefix(s, "sha256:")
	return ok && len(hex) == 64 && strings.Trim(hex, "0123456789abcdef") == ""
}

// Status is secruna.guard-status/v1, the output of secruna guard status --json (§13.1).
type Status struct {
	Schema         string          `json:"schema"`
	GeneratedAt    string          `json:"generated_at"`
	SecrunaVersion string          `json:"secruna_version"`
	Policy         PolicyStatus    `json:"policy"`
	Device         DeviceStatus    `json:"device"`
	Binary         BinaryStatus    `json:"binary"`
	Clients        []ClientStatus  `json:"clients"`
	Exceptions     ExceptionCounts `json:"exceptions"`
	Pause          *PauseStatus    `json:"pause"`
	Tamper         TamperStatus    `json:"tamper"`
	Log            LogStatus       `json:"log"`

	now                         time.Time
	unassessed                  bool // an input could not be read: never exit 0
	revocationUnknown           bool // the enrolment record of an enrolled device could not be read
	logUnread                   bool // the log line may miss records or failures; also unassessed
	exceptionsKnown, pauseKnown bool
	trust                       *TrustStatus // text form only; nil is not assessed
	trustRequested              bool         // StatusOptions.Trust was supplied
}

// TrustStatus is the repository-policy trust store as status shows it (guard-runtime §12.1): the
// trusted repositories after pruning and the number of entries pruned because their root no
// longer exists.
type TrustStatus struct {
	Entries []TrustedRepo
	Pruned  int
}

// TrustedRepo is one trust entry: the repository root in display form and the trusted policy hash.
type TrustedRepo struct {
	Root, PolicySHA256 string
}

func (t *TrustStatus) entries() []TrustedRepo {
	if t == nil {
		return nil
	}
	return t.Entries
}

// DeviceStatus is the device member. Revoked is nil when the enrolment record cannot be read.
type DeviceStatus struct {
	Enrolled bool   `json:"enrolled"`
	DeviceID string `json:"device_id,omitempty"`
	Revoked  *bool  `json:"revoked,omitempty"`
}

// PolicyStatus is the policy member: the effective policy and the state of each layer.
type PolicyStatus struct {
	Name       string `json:"name"`
	PolicyHash string `json:"policy_hash"`
	Mode       string `json:"mode"`
	Source     string `json:"source"`
	// BundleVersion, BundleFetchedAt and MembershipValidUntil describe the held Control bundle (§14.5);
	// absent for a local policy.
	BundleVersion        *int64  `json:"bundle_version,omitempty"`
	BundleFetchedAt      *string `json:"bundle_fetched_at,omitempty"`
	MembershipValidUntil *string `json:"membership_valid_until,omitempty"`
	// MaxAgeHours is policy.max_age_hours of the held membership, absent without a limit; Stale is nil when it is
	// not assessed (§14.5).
	MaxAgeHours *int          `json:"max_age_hours,omitempty"`
	Stale       *bool         `json:"stale,omitempty"`
	Layers      []LayerStatus `json:"layers"`
	LastError   *string       `json:"last_error"`
	// Age is the time since the last successful membership fetch, nil when unknown; shown in the text form only.
	Age *time.Duration `json:"-"`
	// SyncError is the last_error of the last secruna sync. The JSON form has it as last_error while the policy
	// itself is assessed; it does not make status fail.
	SyncError string `json:"-"`
	// HookEnforced reports that the stage in the hook's cache is that of the held Control bundle and membership;
	// while false the text form says that the hook is not confirmed to use the bundle: it has another stage, or
	// none it can read.
	HookEnforced bool `json:"-"`
}

// LayerStatus is one layer: org, team, repo or user, and active, absent, present_not_trusted,
// invalid or expired.
type LayerStatus struct {
	Layer string `json:"layer"`
	Name  string `json:"name,omitempty"`
	State string `json:"state"`
}

// BinaryStatus is the registered binary of applied.json.
type BinaryStatus struct {
	Path           string `json:"path"`
	SHA256         string `json:"sha256"`
	InstallChannel string `json:"install_channel"`
}

// ClientStatus is one row of the client table.
type ClientStatus struct {
	Client         string   `json:"client"`
	Version        string   `json:"version,omitempty"`
	Installed      bool     `json:"installed"`
	Scope          string   `json:"scope,omitempty"`
	Mode           string   `json:"mode,omitempty"`
	Hook           string   `json:"hook"`
	FailClosed     *bool    `json:"fail_closed,omitempty"`
	LastDecisionAt *string  `json:"last_decision_at,omitempty"`
	Verification   string   `json:"verification,omitempty"`
	Gaps           []string `json:"gaps"`
}

// ExceptionCounts are the active and expired exceptions. ActiveList names the active ones; shown in the
// text form only.
type ExceptionCounts struct {
	Active     int               `json:"active"`
	Expired    int               `json:"expired"`
	ActiveList []ActiveException `json:"-"`
}

// ActiveException is one active exception: its id and its last day.
type ActiveException struct {
	ID, Expires string
}

// PauseStatus is an active pause.
type PauseStatus struct {
	Until  string `json:"until"`
	Reason string `json:"reason"`
}

// TamperStatus is the result of the tamper check (§10.4) that status runs.
type TamperStatus struct {
	Status      string          `json:"status"` // ok, findings, not_checked
	LastCheckAt *string         `json:"last_check_at"`
	Findings    []TamperFinding `json:"findings"`
}

// TamperFinding is one finding of the tamper check. Client is empty for the binary, the
// manifest and the log (selfprotect's client "secruna").
type TamperFinding struct {
	Path   string `json:"path"`
	State  string `json:"state"`
	Client string `json:"client,omitempty"`
	Key    string `json:"key,omitempty"`
}

// LogStatus is the log line: today's events, the chain state and the write failures of 24 hours.
// WriteFailures24h is an upper bound: see logFailures.
type LogStatus struct {
	EventsToday      int    `json:"events_today"`
	Chain            string `json:"chain"`
	HeadSeq          int64  `json:"head_seq"`
	WriteFailures24h int    `json:"write_failures_24h"`
}

// StatusOptions are the inputs of BuildStatus. The caller supplies what needs the compiler, apply
// and selfprotect; a nil Policy or Tamper, or one that errs, is not assessed and exits 1.
type StatusOptions struct {
	Home, Version string
	Now           func() time.Time
	Policy        func(ctx context.Context) PolicyStatus
	// Gaps returns the gap codes of the capability matrix (policy-language B.8) for a target
	// (claude-code, cursor-ide, codex) and version.
	Gaps func(target, version string) []string
	// Tested is the highest tested version per client (docs/compatibility.md, §15 item 5); a
	// client without an entry, or newer than it, gets untested_version.
	Tested map[string]string
	// Managed returns the gap of the Part B verification (B.10) for an install, "" when none.
	Managed func(ctx context.Context, in Install) (string, error)
	Tamper  func(ctx context.Context) ([]TamperFinding, error)
	// Exceptions, Pause and Trust: an error is not assessed and exits 1.
	Exceptions func(ctx context.Context) (ExceptionCounts, error)
	Pause      func(ctx context.Context) (*PauseStatus, error)
	// Trust prunes the trust store and returns what is left; nil or an error is not assessed.
	Trust func(ctx context.Context) (TrustStatus, error)
	// Enrolled reports that the device is enrolled with Control (control/device.json is present), whether or
	// not it holds a readable bundle.
	Enrolled bool
	// Device returns the id and revocation of an enrolled device; a nil Revoked is not assessed and exits 1.
	Device func(ctx context.Context) DeviceStatus
}

// statusManifest is the part of secruna.applied/v1 that status reads.
type statusManifest struct {
	Binary   BinaryStatus    `json:"binary"`
	Installs []statusInstall `json:"installs"`
}

type statusInstall struct {
	Client, Mode, Scope string
	Surface             string // Cursor: ide, cli or any
	ClientVersion       string `json:"client_version"`
	AppliedAt           string `json:"applied_at"`
	FailClosed          bool   `json:"fail_closed"`
	Files               []struct{ Path, Format string }
	Verification        struct{ Status string } `json:"verification"`
}

// BuildStatus reads only local state (applied.json, the client files, the event log) and the
// caller's inputs, and returns the status of §13.1.
func BuildStatus(ctx context.Context, o StatusOptions) Status {
	if o.Now == nil {
		o.Now = time.Now
	}
	now := o.Now().UTC()
	s := Status{Schema: statusSchema, GeneratedAt: now.Format(stampLayout), SecrunaVersion: cmp.Or(o.Version, "0.0.0-dev"), now: now}
	s.Policy = policyOf(ctx, o)
	if o.Enrolled && o.Device != nil {
		s.Device = o.Device(ctx)
		s.revocationUnknown = s.Device.Revoked == nil
		s.unassessed = s.revocationUnknown
	}
	s.Device.Enrolled = o.Enrolled
	findings, tamperErr := []TamperFinding(nil), errors.New("not assessed")
	if o.Tamper != nil {
		findings, tamperErr = o.Tamper(ctx)
	}
	s.Tamper = TamperStatus{Status: "not_checked", Findings: []TamperFinding{}}
	if tamperErr == nil {
		stamp := now.Format(stampLayout)
		s.Tamper = TamperStatus{Status: "ok", LastCheckAt: &stamp, Findings: []TamperFinding{}}
		for _, f := range findings {
			if !slices.Contains([]string{"claude-code", "cursor", "codex", "copilot"}, f.Client) {
				f.Client = ""
			}
			s.Tamper.Findings = append(s.Tamper.Findings, f)
		}
		slices.SortFunc(s.Tamper.Findings, func(a, b TamperFinding) int {
			return cmp.Or(cmp.Compare(a.Client, b.Client), cmp.Compare(a.Path, b.Path), cmp.Compare(a.Key, b.Key), cmp.Compare(a.State, b.State))
		})
		if len(s.Tamper.Findings) > 0 {
			s.Tamper.Status = "findings"
		}
	}

	var m statusManifest
	raw, err := readHomeFile(ctx, filepath.Join(o.Home, "state", "applied.json"))
	if err != nil || len(raw) > maxManifest || json.Unmarshal(raw, &m) != nil || len(m.Installs) == 0 {
		s.unassessed = true
	}
	var installed []string
	for _, in := range m.Installs {
		installed = append(installed, in.Client)
	}
	log, lastDecision, complete := readLog(ctx, o.Home, now, installed)
	failures, err := logFailures(ctx, o.Home, now)
	log.WriteFailures24h += failures
	s.Log = log
	if !complete || err != nil {
		s.logUnread, s.unassessed = true, true
	}
	s.Binary = m.Binary
	if !isDigest(s.Binary.SHA256) {
		s.Binary.SHA256 = zeroDigest // not the hash of the running binary, which need not be the registered one
	}
	if !slices.Contains([]string{"homebrew", "npm", "release", "plugin", "unknown"}, s.Binary.InstallChannel) {
		s.Binary.InstallChannel = "unknown"
	}
	for _, name := range []string{"claude-code", "cursor", "codex"} {
		i := slices.IndexFunc(m.Installs, func(in statusInstall) bool { return in.Client == name })
		if i < 0 {
			s.Clients = append(s.Clients, ClientStatus{Client: name, Hook: HookNotInstalled, Gaps: []string{}})
			continue
		}
		mi := m.Installs[i]
		in := Install{Client: mi.Client, Mode: mi.Mode, Scope: mi.Scope, ClientVersion: mi.ClientVersion}
		for _, f := range mi.Files {
			if f.Format == "json" {
				in.Files = append(in.Files, f.Path)
			}
		}
		s.Clients = append(s.Clients, s.client(ctx, o, in, mi, s.Tamper.Findings, lastDecision))
	}
	for _, mi := range m.Installs {
		if !slices.Contains([]string{"claude-code", "cursor", "codex"}, mi.Client) {
			s.unassessed = true // an install status cannot show is not a healthy one
		}
	}
	s.Clients = append(s.Clients, ClientStatus{Client: "copilot", Hook: HookNotSupported, Gaps: []string{"scan_only"}})

	s.Exceptions, s.Pause = ExceptionCounts{}, nil
	if o.Exceptions != nil {
		if e, err := o.Exceptions(ctx); err == nil {
			s.Exceptions, s.exceptionsKnown = e, true
		} else {
			s.unassessed = true
		}
	}
	if o.Pause != nil {
		if p, err := o.Pause(ctx); err == nil {
			s.Pause, s.pauseKnown = p, true
		} else {
			s.unassessed = true
		}
	}
	if s.trustRequested = o.Trust != nil; s.trustRequested {
		if t, err := o.Trust(ctx); err == nil {
			s.trust = &t
		} else {
			s.unassessed = true
		}
	}
	return s
}

func policyOf(ctx context.Context, o StatusOptions) PolicyStatus {
	unknown := func(msg string) PolicyStatus {
		return PolicyStatus{PolicyHash: zeroDigest, Mode: "observe", Source: "local", Layers: []LayerStatus{}, LastError: &msg}
	}
	if o.Policy == nil {
		return unknown("the policy was not assessed")
	}
	p := o.Policy(ctx)
	// The sync state does not depend on the policy being readable.
	notAssessed := func(msg string) PolicyStatus {
		u := unknown(msg)
		u.SyncError, u.MaxAgeHours, u.Stale, u.Age = p.SyncError, p.MaxAgeHours, p.Stale, p.Age
		return u
	}
	switch {
	case p.LastError != nil:
		return notAssessed(*p.LastError)
	case !isDigest(p.PolicyHash) || (p.Mode != "observe" && p.Mode != "enforce") || (p.Source != "local" && p.Source != "control"):
		return notAssessed("the policy state is not readable")
	}
	if p.Layers == nil {
		p.Layers = []LayerStatus{}
	}
	// The order of the ux §2.5 sample, whatever order the reader gives.
	order := []string{"builtin", "org", "system", "team", "repo", "user"}
	p.Layers = slices.Clone(p.Layers)
	slices.SortStableFunc(p.Layers, func(a, b LayerStatus) int {
		return cmp.Compare(slices.Index(order, a.Layer), slices.Index(order, b.Layer))
	})
	return p
}

// client is the row of one install: hook state, gaps, last decision.
func (s *Status) client(ctx context.Context, o StatusOptions, in Install, mi statusInstall, findings []TamperFinding, last map[string]time.Time) ClientStatus {
	c := ClientStatus{Client: in.Client, Version: in.ClientVersion, Installed: true, Scope: in.Scope, Mode: in.Mode, FailClosed: &mi.FailClosed, Gaps: []string{}}
	if !slices.Contains([]string{"user", "project", "system"}, c.Scope) {
		c.Scope, s.unassessed = "", true
	}
	if c.Mode != "observe" && c.Mode != "enforce" {
		c.Mode, s.unassessed = "", true
	}
	// The verification values of secruna.applied/v1 in the words of guard-status. not_verifiable is what
	// apply records when no round trip ran; an absent or unknown value is not a healthy install.
	switch v := mi.Verification.Status; v {
	case "ok", "trust_pending":
		c.Verification = v
	case "round_trip_failed", "managed_precedence_discards", "managed_hooks_only_blocks":
		c.Verification = verifyFailed
	case "not_verifiable":
		c.Verification = verifyNotRun
	default:
		c.Verification, s.unassessed = verifyNotRun, true
	}
	t, decided := last[in.Client]
	if decided {
		stamp := t.Format(stampLayout)
		c.LastDecisionAt = &stamp
	}
	managed := ""
	if o.Managed != nil {
		var err error
		if managed, err = o.Managed(ctx, in); err != nil {
			s.unassessed = true
		}
	}
	// Only a decision since the last apply shows that Codex trusts the registration of that apply (B.10 V10).
	applied, err := time.Parse(time.RFC3339Nano, mi.AppliedAt)
	c.Hook = hookState(in, c.Verification, managed, findings, decided && err == nil && !t.Before(applied))
	target := map[string]string{"claude-code": "claude-code", "cursor": "cursor-ide", "codex": "codex"}[in.Client]
	if in.Client == "cursor" && !slices.Contains([]string{"", "any", "ide"}, mi.Surface) {
		target = "cursor-cli" // guard apply takes any for the IDE; the CLI column has the most gaps
		s.unassessed = s.unassessed || mi.Surface != "cli"
	}
	var gaps []string
	if o.Gaps != nil {
		gaps = o.Gaps(target, in.ClientVersion)
	}
	if managed != "" && managed != trustGap && managed != HookModified {
		gaps = append(gaps, managed)
	}
	if slices.ContainsFunc(findings, func(f TamperFinding) bool { return f.Client == in.Client && f.State == hooksDisabled }) {
		gaps = append(gaps, hooksDisabled)
	}
	if tested, ok := o.Tested[in.Client]; !ok || !versionAtMost(in.ClientVersion, tested) {
		gaps = append(gaps, untestedGap)
	}
	for _, g := range gaps {
		if (g != trustGap || c.Hook == HookTrustPending) && !slices.Contains(c.Gaps, g) {
			c.Gaps = append(c.Gaps, g)
		}
	}
	if c.Hook == HookTrustPending && !slices.Contains(c.Gaps, trustGap) {
		c.Gaps = append(c.Gaps, trustGap)
	}
	return c
}

// hookState is the hook value of one install: tamper findings first, then the registrations read
// from the client files (§13.2 check 2), the registered binary, the managed verification and
// Codex trust (B.8: pending until trusted, the first decision observed after apply).
func hookState(in Install, verification, managed string, findings []TamperFinding, trusted bool) string {
	for _, f := range findings {
		switch {
		case f.Client == "" && f.State == "binary_missing":
			return HookBinaryMissing
		case f.Client != in.Client:
		case f.State == "removed":
			return HookMissing
		case f.State == "managed_precedence_discards":
			return HookDiscarded
		default:
			return HookModified
		}
	}
	regs, res := registrations(in)
	if res.Status != StatusOK {
		if len(regs) == 0 {
			return HookMissing
		}
		return HookModified
	}
	for _, r := range regs {
		if info, err := os.Stat(r.argv[0]); err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
			return HookBinaryMissing
		}
	}
	switch managed {
	case HookManagedOnly, HookDiscarded:
		return managed
	case HookModified, hooksDisabled:
		return HookModified
	}
	if (managed == trustGap || verification == "trust_pending") && !trusted {
		return HookTrustPending
	}
	return HookOK
}

// readLog reads the chain state and, from the daily files, today's events, the log write
// failures (guard.error log.*) of the last 24 hours and the last decision per client. It reads the
// files newest first and stops before the 24-hour window once every client of clients has a
// decision. It returns false when a file it needed could not be read to its end.
func readLog(ctx context.Context, home string, now time.Time, clients []string) (LogStatus, map[string]time.Time, bool) {
	st, last, complete := LogStatus{Chain: "broken"}, map[string]time.Time{}, true
	if rep, err := eventlog.Verify(ctx, home); err == nil {
		st.HeadSeq = max(rep.Head.Seq, 0)
		if rep.Intact() {
			st.Chain = "intact"
		}
	}
	entries, _ := os.ReadDir(filepath.Join(home, "events"))
	var files []string
	for _, e := range entries {
		if _, err := time.Parse(time.DateOnly+".jsonl", e.Name()); err == nil && e.Type().IsRegular() {
			files = append(files, e.Name())
		}
	}
	slices.Sort(files)
	slices.Reverse(files)
	today, window := now.Format(time.DateOnly)+".jsonl", now.Add(-24*time.Hour).Format(time.DateOnly)+".jsonl"
	for _, name := range files[:min(len(files), maxLogFiles)] {
		if name < window && !slices.ContainsFunc(clients, func(c string) bool { return last[c].IsZero() }) {
			break
		}
		f, err := os.Open(filepath.Join(home, "events", name)) //nolint:gosec // G304: a daily file of the log.
		if err != nil {
			complete = complete && errors.Is(err, os.ErrNotExist) // pruned since the listing
			continue
		}
		lr := &io.LimitedReader{R: f, N: maxLogFile + 1}
		sc := bufio.NewScanner(lr)
		sc.Buffer(make([]byte, 64<<10), maxLogLine)
		for sc.Scan() {
			var r struct {
				Type, Client, TS string
				Error            *struct{ Code string }
			}
			if json.Unmarshal(sc.Bytes(), &r) != nil {
				continue // no record: the chain is broken
			}
			ts, err := time.Parse(time.RFC3339Nano, r.TS)
			if name == today {
				st.EventsToday++
			}
			switch {
			case err != nil:
			case r.Type == "guard.decision" && ts.After(last[r.Client]):
				last[r.Client] = ts.UTC()
			case r.Type == "guard.error" && r.Error != nil && strings.HasPrefix(r.Error.Code, "log.") && now.Sub(ts) <= 24*time.Hour:
				st.WriteFailures24h++
			}
		}
		if sc.Err() != nil || lr.N <= 0 {
			complete = false
		}
		_ = f.Close()
	}
	return st, last, complete
}

// logFailures is the number of failed appends that the hook counted in state/log-failures.json, when the
// last one is within 24 hours. The file holds a running count and only the time of the last failure, so
// that the number is an upper bound. A counter that cannot be read is an error, not zero.
func logFailures(ctx context.Context, home string, now time.Time) (int, error) {
	path := filepath.Join(home, "state", "log-failures.json")
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	var counted struct {
		Count  int       `json:"count"`
		LastAt time.Time `json:"last_at"`
	}
	raw, err := readHomeFile(ctx, path)
	if err != nil || len(raw) > maxManifest || json.Unmarshal(raw, &counted) != nil ||
		counted.Count < 1 || counted.Count > math.MaxInt32 || counted.LastAt.IsZero() {
		return 0, errors.New("doctor: unreadable log failure counter")
	}
	if now.Sub(counted.LastAt) > 24*time.Hour {
		return 0, nil
	}
	return counted.Count, nil
}

// versionAtMost reports whether version parses and is not newer than tested.
func versionAtMost(version, tested string) bool {
	a, okA := dotted(version)
	b, okB := dotted(tested)
	if !okA || !okB {
		return false
	}
	return slices.Compare(a, b) <= 0
}

func dotted(v string) ([]int, bool) {
	v, _, _ = strings.Cut(v, "-")
	parts := strings.Split(v, ".")
	out := make([]int, 4)
	if len(parts) < 2 || len(parts) > 4 {
		return nil, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return nil, false
		}
		out[i] = n
	}
	return out, true
}

// Failed reports whether status exits 1: an installed client is not ok or its recorded verification
// failed, a tamper finding is open or the check did not run, the policy, an install, the exceptions,
// the pause or the trust store could not be read, or the chain is broken.
func (s Status) Failed() bool {
	return s.unassessed || s.Tamper.Status != "ok" || s.Policy.LastError != nil || s.Log.Chain != "intact" ||
		slices.ContainsFunc(s.Clients, func(c ClientStatus) bool { return c.Installed && (c.Hook != HookOK || c.Verification == verifyFailed) })
}

// JSON is the --json form, indented.
func (s Status) JSON() ([]byte, error) {
	if s.Policy.LastError == nil && s.Policy.SyncError != "" {
		msg := []rune(s.Policy.SyncError)
		short := string(msg[:min(len(msg), maxLastError)])
		s.Policy.LastError = &short
	}
	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("doctor: status: %w", err)
	}
	return append(raw, '\n'), nil
}

// gapText is the display text of a gap code in the text form (ux §2.5); another code prints
// with spaces for underscores.
func gapText(g string) string {
	switch g {
	case "ask_not_enforced_on_preToolUse":
		return "ask not enforced on preToolUse (uses shell/MCP events)"
	case "no_native_ask":
		return "no native ask (out-of-band approval)"
	case "hook_failure_does_not_block":
		return "hook errors do not block"
	case "scan_only":
		return "not supported by Guard (Scan only)"
	}
	return strings.ReplaceAll(g, "_", " ")
}

// RenderStatus is the text form, structured as the ux §2.5 sample.
func RenderStatus(s Status) string {
	var b strings.Builder
	line := func(label, format string, args ...any) {
		fmt.Fprintf(&b, "%-14s"+format+"\n", append([]any{label}, args...)...)
	}
	p := s.Policy
	if p.LastError != nil {
		line("policy", "not assessed (%s)", clean(*p.LastError))
	} else {
		line("policy", "%s (%s) %s…   source: %s", clean(cmp.Or(p.Name, "—")), p.Mode, p.PolicyHash[:min(len(p.PolicyHash), 11)], p.Source)
	}
	var layers []string
	for _, l := range p.Layers {
		name := map[string]string{"org": "organisation", "repo": "repository"}[l.Layer]
		name = strings.TrimSpace(cmp.Or(name, l.Layer) + " " + clean(l.Name))
		layers = append(layers, name+map[string]string{"active": " ✓", "absent": " —", "present_not_trusted": " (present, not trusted)"}[l.State]+
			map[bool]string{true: " (" + l.State + ")"}[l.State == "invalid" || l.State == "expired"])
	}
	line("layers", "%s", cmp.Or(strings.Join(layers, "   "), "—"))
	enrolled := "enrolled"
	switch {
	case s.revocationUnknown:
		enrolled = "enrolled (revocation not assessed)"
	case s.Device.Revoked != nil && *s.Device.Revoked:
		enrolled = "enrolment revoked — run secruna logout, then secruna login"
	}
	held := p.Source == "control" && p.LastError == nil && p.BundleVersion != nil
	switch {
	case held:
		line("device", "%s", enrolled)
		fetched, until := "fetched —", "—"
		if p.BundleFetchedAt != nil {
			if t, err := time.Parse(time.RFC3339Nano, *p.BundleFetchedAt); err == nil {
				fetched = "fetched " + ago(s.now.Sub(t))
			}
		}
		if p.MembershipValidUntil != nil {
			until = clean(*p.MembershipValidUntil)
		}
		line("control", "bundle %d, %s · membership valid until %s", *p.BundleVersion, fetched, until)
		if !p.HookEnforced {
			line("", "not confirmed as the bundle the hook uses; run secruna sync")
		}
	case s.Device.Enrolled:
		// Enrolled, but no bundle that verifies and compiles: say so rather than "not enrolled".
		line("device", "%s", enrolled)
		line("control", "no verified bundle held")
	default:
		line("device", "not enrolled")
	}
	switch {
	case p.Stale == nil:
	case *p.Stale && (p.Age == nil || p.MaxAgeHours == nil):
		line("", "policy age not assessed: treated as over the maximum age")
	case *p.Stale:
		line("", "policy age %d h exceeds the maximum of %d h", int(p.Age.Hours()), *p.MaxAgeHours)
	case p.Age != nil && p.MaxAgeHours != nil:
		line("", "policy age %d h, maximum %d h", int(p.Age.Hours()), *p.MaxAgeHours)
	}
	if (held || s.Device.Enrolled) && p.SyncError != "" {
		line("", "last sync error: %s", clean(p.SyncError))
	}
	b.WriteString("\n")
	tw := tabwriter.NewWriter(&b, 0, 0, 3, ' ', 0)
	_, _ = fmt.Fprintln(tw, "client\tversion\tscope\thook\tlast decision\tgaps")
	for _, c := range s.Clients {
		var gaps []string
		for _, g := range c.Gaps {
			gaps = append(gaps, gapText(g))
		}
		switch c.Verification {
		case verifyFailed:
			gaps = append(gaps, "verification failed")
		case verifyNotRun:
			gaps = append(gaps, "verification not run")
		}
		hook := map[string]string{HookNotSupported: "—", HookNotInstalled: "not installed"}[c.Hook]
		last := "—"
		if c.LastDecisionAt != nil {
			t, _ := time.Parse(time.RFC3339Nano, *c.LastDecisionAt)
			last = ago(s.now.Sub(t))
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", c.Client, cmp.Or(clean(c.Version), "—"), cmp.Or(c.Scope, "—"), cmp.Or(hook, c.Hook), last, cmp.Or(strings.Join(gaps, "; "), "—"))
	}
	_ = tw.Flush()
	b.WriteString("\n")
	switch {
	case !s.trustRequested:
	case s.trust == nil:
		line("trust", "not assessed")
	case len(s.trust.Entries) == 0:
		line("trust", "none")
	}
	for i, e := range s.trust.entries() {
		line(map[bool]string{true: "trust"}[i == 0], "%s (%s…)", clean(e.Root), clean(e.PolicySHA256[:min(len(e.PolicySHA256), 15)]))
	}
	if s.trust != nil && s.trust.Pruned > 0 {
		line("", "%d pruned: the repository no longer exists", s.trust.Pruned)
	}
	if s.exceptionsKnown {
		var active []string
		for _, e := range s.Exceptions.ActiveList {
			active = append(active, clean(e.ID)+", expires "+clean(e.Expires))
		}
		named := ""
		if len(active) > 0 {
			named = " (" + strings.Join(active, "; ") + ")"
		}
		line("exceptions", "%d active%s · %d expired", s.Exceptions.Active, named, s.Exceptions.Expired)
		if n := s.Exceptions.Expired; n > 0 {
			line("", "%d expired exception%s, ignored; secruna guard except list --all lists it", n, map[bool]string{true: "s"}[n > 1])
		}
	} else {
		line("exceptions", "not assessed")
	}
	switch {
	case !s.pauseKnown:
		line("pause", "not assessed")
	case s.Pause == nil:
		line("pause", "none")
	default:
		line("pause", "until %s (%s)", s.Pause.Until, clean(s.Pause.Reason))
	}
	switch s.Tamper.Status {
	case "ok":
		line("tamper", "ok")
	case "findings":
		line("tamper", "%d open finding%s", len(s.Tamper.Findings), map[bool]string{true: "s"}[len(s.Tamper.Findings) > 1])
		for _, f := range s.Tamper.Findings {
			line("", "%-11s%-14s%s", f.State, cmp.Or(f.Client, "secruna"), strings.TrimSpace(clean(f.Path)+" "+clean(f.Key)))
		}
	default:
		line("tamper", "not checked")
	}
	upTo := map[bool]string{true: "up to "}[s.Log.WriteFailures24h > 0]
	line("log", "%s events today · chain %s · %s%d write failures in 24 h", thousands(s.Log.EventsToday), s.Log.Chain, upTo, s.Log.WriteFailures24h)
	if s.logUnread {
		line("", "log state not fully read: the counts may be too low")
	}
	return b.String()
}

func ago(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%d s ago", max(int(d.Seconds()), 0))
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%d h ago", int(d.Hours()))
	}
	return fmt.Sprintf("%d d ago", int(d.Hours()/24))
}

func thousands(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// clean replaces control characters of a value from a file, so that the text form cannot carry
// terminal escapes.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return '?'
		}
		return r
	}, s)
}
