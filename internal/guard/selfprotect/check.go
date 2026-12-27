// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfprotect

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/secruna/secruna/internal/guard/state"
	"github.com/secruna/secruna/internal/platform/fslock"
	"github.com/secruna/secruna/pkg/canon"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/schema"
)

// The triggers of the tamper check (guard-runtime §10.4, tamper.trigger of §8.2).
const (
	TriggerHook   = "hook"
	TriggerStatus = "status"
	TriggerDoctor = "doctor"
	TriggerSync   = "sync"
	TriggerApply  = "apply"
)

// EmptyDigest is findings_digest when there is no finding (guard-runtime §14.7 example).
const EmptyDigest = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

// Limits of the check (§10.4 step 1.3: a file is read up to 1 MiB).
const (
	hookInterval = 10 * time.Minute
	repeatAfter  = 24 * time.Hour
	lockBudget   = 100 * time.Millisecond
	maxFile      = 1 << 20
	maxManifest  = 4 << 20
	maxBinary    = 512 << 20
	maxLogTail   = 32 << 10
	maxPath      = 4096
	maxKey       = 512
	tomlBegin    = "# >>> secruna (managed by secruna guard apply; do not edit) >>>"
	tomlEnd      = "# <<< secruna <<<"
)

// ErrNotInstalled is returned when applied.json is absent: there is nothing to compare, which
// is not a clean result.
var ErrNotInstalled = errors.New("selfprotect: no applied.json: Guard is not installed")

// Options is one run of the tamper check. Home, Now, NewID and Append are required.
type Options struct {
	Home     string // $SECRUNA_HOME, absolute
	Manifest string // applied.json; "" is $SECRUNA_HOME/state/applied.json
	UserHome string // the user's home directory, for settings discovery and the "~/" path form of §8.4
	Trigger  string // one of the Trigger constants
	Version  string // secruna_version of the record
	// ProjectRoot is the active repository; empty uses the working directory.
	ProjectRoot string
	// Getenv supplies client configuration redirects (CLAUDE_CONFIG_DIR, CODEX_HOME); nil reads
	// none. The directories of the manifest's own files are checked either way. Hook callers
	// must supply the trusted installation environment rather than tool-controlled overrides.
	Getenv func(string) string
	// Force runs a hook check before its 10-minute interval (Claude Code ConfigChange).
	Force  bool
	Now    func() time.Time
	NewID  func() string
	Append func(ctx context.Context, rec schema.Event) error
	// Managed returns the managed_precedence_discards findings of the Part B verification
	// (internal/guard/apply StaticChecks, which this package cannot import); nil skips step 3.
	// An error is a finding: the precedence is not known.
	Managed func(ctx context.Context) ([]schema.TamperFinding, error)
	// Settings parses the clients' settings files (steps 1.4, 1.5 and 2). Without it a JSON or
	// TOML file is reported unreadable: never "ok".
	Settings Settings
	// Upgraded reports whether the installation channel's own record confirms an upgrade of
	// the binary at the path (§10.4 step 5); nil is "no record".
	Upgraded func(ctx context.Context, binaryPath string) bool
	// LockOptions tunes the wait for state/tamper.lock; a zero Budget is 100 ms.
	LockOptions fslock.Options
}

// Settings is the settings parser of the tamper check. internal/guard/apply supplies the one
// built on internal/scan/parse, which this package cannot import: the hook imports this package
// for its built-in layer, and the hook's import graph holds no Scan package (guard-runtime
// §2.1 rule 3).
type Settings struct {
	// JSON parses a JSON or JSONC document; ok is false when it does not parse, has a duplicate
	// key or its root is not an object.
	JSON func(ctx context.Context, data []byte) (doc JSONDoc, ok bool)
	// TOML parses a TOML document; ok is false when it does not parse. hooksOff reports
	// [features] hooks = false.
	TOML func(ctx context.Context, data []byte) (hooksOff, ok bool)
}

// JSONDoc returns the node at a JSON pointer of a parsed document.
type JSONDoc func(pointer string) (JSONNode, bool)

// JSONNode is a node of a parsed JSON document: its kind ("object", "array", "bool" or
// "other"), its text, the texts of its elements for an array, and its value for a bool.
type JSONNode struct {
	Kind     string
	Text     []byte
	Elements [][]byte
	Bool     bool
}

// Result is the outcome of one run.
type Result struct {
	Ran        bool // false when the hook's check was not due
	Unassessed bool // the check could not run: never "ok"
	Findings   []schema.TamperFinding
	Digest     string // findings_digest
	Recorded   bool   // a guard.tamper.detected record was appended
	// Skipped are the steps this run did not assess (StepBinary, StepManaged), sorted.
	Skipped []string
}

// The steps a run can skip (Result.Skipped).
const (
	StepBinary  = "binary"             // step 5: only status, doctor and sync hash the binary
	StepManaged = "managed_precedence" // step 3: Options.Managed is nil
)

// ExitCode is the exit code of guard status for the tamper part (§13.1): 1 with an open finding
// or a check that could not run or was not due.
func (r Result) ExitCode() int {
	if !r.Ran || r.Unassessed || len(r.Findings) > 0 {
		return 1
	}
	return 0
}

// ClientStatus is what guard status reports for a client (US-3.11 row 2).
func (r Result) ClientStatus(client string) string {
	switch {
	case !r.Ran || r.Unassessed || slices.ContainsFunc(r.Findings, func(f schema.TamperFinding) bool { return f.Client == "secruna" }):
		return "not assessed"
	case slices.ContainsFunc(r.Findings, func(f schema.TamperFinding) bool { return f.Client == client }):
		return "tampered or removed"
	default:
		return "ok"
	}
}

// manifest is the part of secruna.applied/v1 (§11.2) that the check reads.
type manifest struct {
	Schema   string `json:"schema"`
	Revision int    `json:"revision"`
	Binary   struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
	} `json:"binary"`
	Installs []struct {
		Client      string         `json:"client"`
		ProjectRoot string         `json:"project_root"`
		Files       []manifestFile `json:"files"`
	} `json:"installs"`
}

type manifestFile struct {
	Path           string `json:"path"`
	Format         string `json:"format"`
	Strategy       string `json:"strategy"`
	WrittenSHA256  string `json:"written_sha256"`
	WrittenSize    int64  `json:"written_size"`
	WrittenMtimeNS int64  `json:"written_mtime_ns"`
	Owned          []struct {
		Pointer     string `json:"pointer"`
		Kind        string `json:"kind"`
		ValueSHA256 string `json:"value_sha256"`
	} `json:"owned"`
}

type run struct {
	opt          Options
	prior        []state.AcceptedChange
	accepted     []state.AcceptedChange
	findings     []schema.TamperFinding
	hookSettings []state.HookSetting
	priorLog     state.LogStamp
	logStamp     state.LogStamp
	stats        map[string]lstat // one lstat per path and run
	rewrite      bool             // tamper.json is absent or invalid
	skipped      []string         // Result.Skipped
}

type lstat struct {
	info fs.FileInfo
	err  error
}

// lstat is os.Lstat once per path and run: a manifest file is also a settings file of step 2.
func (r *run) lstat(path string) (fs.FileInfo, error) {
	if s, ok := r.stats[path]; ok {
		return s.info, s.err
	}
	info, err := os.Lstat(path)
	r.stats[path] = lstat{info, err}
	return info, err
}

// Check runs the tamper detection of guard-runtime §10.4 steps 1 to 4, 5 (binary, outside
// the hook) and 6, and records the result in state/tamper.json. Every path is a manifest,
// client settings or Guard state path; no content of a file reaches a finding or an error.
func Check(ctx context.Context, opt Options) (Result, error) {
	if opt.Home == "" || opt.Now == nil || opt.NewID == nil || opt.Append == nil {
		return Result{Unassessed: true}, errors.New("selfprotect: the check needs a home, a clock, an id source and an event log")
	}
	if err := ctx.Err(); err != nil {
		return Result{Unassessed: true}, err
	}
	now := opt.Now().UTC()
	// An invalid tamper.json is the zero state: no accepted change of it is trusted.
	st, stErr := state.LoadTamper(ctx, opt.Home)
	if opt.Trigger == TriggerHook && !opt.Force && !st.LastCheckAt.After(now) && now.Sub(st.LastCheckAt) < hookInterval {
		return Result{}, nil
	}
	if opt.Manifest == "" {
		opt.Manifest = filepath.Join(opt.Home, "state", "applied.json")
	}
	r := &run{opt: opt, skipped: []string{StepBinary}, prior: st.Accepted, priorLog: st.Log, stats: make(map[string]lstat), rewrite: stErr != nil || st.LastCheckAt.IsZero()}
	data, ok, err := readFile(opt.Manifest, maxManifest)
	if err == nil && !ok {
		return Result{Unassessed: true}, ErrNotInstalled
	}
	var m manifest
	if err != nil || json.Unmarshal(data, &m) != nil || m.Schema != "secruna.applied/v1" || m.Revision < 1 {
		r.add("secruna", opt.Manifest, "", "unreadable")
	} else {
		for _, in := range m.Installs {
			for _, f := range in.Files {
				r.file(ctx, in.Client, f)
			}
		}
		r.checkHookSettings(ctx, m, st.HookSettings)
		if (opt.Trigger == TriggerStatus || opt.Trigger == TriggerDoctor || opt.Trigger == TriggerSync) && m.Binary.Path != "" {
			r.skipped = nil
			r.binary(ctx, m.Binary.Path, m.Binary.SHA256)
		}
	}
	if opt.Managed == nil {
		r.skipped = append(r.skipped, StepManaged)
	} else {
		found, err := opt.Managed(ctx)
		if err != nil {
			found = []schema.TamperFinding{{Client: "secruna", Path: opt.Manifest, State: "managed_precedence_discards"}}
		}
		for _, f := range found {
			r.add(f.Client, f.Path, f.Key, f.State)
		}
	}
	r.log()
	return r.finish(ctx, st, now)
}

// add records a finding in the path form of §8.4.
func (r *run) add(client, path, key, st string) {
	if home := r.opt.UserHome; home != "" {
		if rel, ok := strings.CutPrefix(path, strings.TrimRight(home, `/\`)+string(filepath.Separator)); ok {
			path = "~/" + rel
		}
	}
	path = filepath.ToSlash(path)
	r.findings = append(r.findings, schema.TamperFinding{Client: client, Path: path[:min(len(path), maxPath)], Key: key[:min(len(key), maxKey)], State: st})
}

// unchanged is steps 1.2 and the accepted-change shortcut: size and mtime equal to what apply
// wrote, or to a change accepted against the same written hash.
func (r *run) unchanged(path, base string, size, mtimeNS int64, info fs.FileInfo) bool {
	for _, a := range r.prior {
		if a.Path == path && a.BaseSHA256 == base && a.Size == info.Size() && a.MtimeNS == info.ModTime().UnixNano() {
			r.accepted = append(r.accepted, a)
			return true
		}
	}
	return mtimeNS != 0 && size == info.Size() && mtimeNS == info.ModTime().UnixNano()
}

// file is step 1 for one manifest file, with step 2 for the files it reads.
func (r *run) file(ctx context.Context, client string, f manifestFile) {
	info, err := r.lstat(f.Path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		r.add(client, f.Path, "", "removed")
		return
	case err != nil:
		r.add(client, f.Path, "", "unreadable")
		return
	case !info.Mode().IsRegular():
		r.add(client, f.Path, "", "modified")
		return
	case r.unchanged(f.Path, f.WrittenSHA256, f.WrittenSize, f.WrittenMtimeNS, info):
		return
	}
	data, ok, err := readFile(f.Path, maxFile)
	if err != nil || !ok {
		r.add(client, f.Path, "", "unreadable")
		return
	}
	sum, before := sha(data), len(r.findings)
	if f.Strategy == "owned_file" && sum != f.WrittenSHA256 { // the whole file is Guard's (step 1.4)
		r.add(client, f.Path, "", "modified")
		return
	}
	if f.Strategy == "owned_file" || r.owned(ctx, client, f, bytes.TrimPrefix(data, []byte("\xEF\xBB\xBF"))) && len(r.findings) == before {
		r.accepted = append(r.accepted, state.AcceptedChange{
			Path: f.Path, BaseSHA256: f.WrittenSHA256, SHA256: sum, Size: info.Size(), MtimeNS: info.ModTime().UnixNano(),
		})
	}
}

// owned is steps 1.4, 1.5 and 2: parse with the client's format, check every owned entry and
// the hook-disabling settings. It returns false when the file did not parse.
func (r *run) owned(ctx context.Context, client string, f manifestFile, data []byte) bool {
	present := func(string, string, string) bool { return false }
	switch {
	case f.Format == "json" || f.Format == "jsonc":
		var doc JSONDoc
		ok := false
		if r.opt.Settings.JSON != nil {
			doc, ok = r.opt.Settings.JSON(ctx, data)
		}
		if !ok {
			r.add(client, f.Path, "", "unreadable")
			return false
		}
		present = func(ptr, kind, value string) bool { return jsonOwned(doc, f, ptr, kind, value) }
		if n, found := doc("/disableAllHooks"); client == "claude-code" && found && n.Kind == "bool" && n.Bool {
			r.add(client, f.Path, "disableAllHooks", "hooks_disabled")
		}
	case f.Format == "toml":
		hooksOff, ok := false, false
		if r.opt.Settings.TOML != nil {
			hooksOff, ok = r.opt.Settings.TOML(ctx, data)
		}
		if !ok {
			r.add(client, f.Path, "", "unreadable")
			return false
		}
		if client == "codex" && hooksOff {
			r.add(client, f.Path, "features.hooks", "hooks_disabled")
		}
		fallthrough
	case f.Strategy == "append_line":
		segs := segments(data, f.Strategy)
		present = func(_, _, v string) bool { return slices.Contains(segs, v) }
	}
	for _, o := range f.Owned {
		if !present(o.Pointer, o.Kind, o.ValueSHA256) {
			r.add(client, f.Path, o.Pointer, "modified")
		}
	}
	return true
}

// checkHookSettings is step 2, independent of registration hashes and owned entries.
// Only successfully parsed settings with no disabling flag receive the stat shortcut.
func (r *run) checkHookSettings(ctx context.Context, m manifest, prior []state.HookSetting) {
	project := r.opt.ProjectRoot
	if project == "" {
		var err error
		project, err = os.Getwd()
		if err != nil {
			r.add("secruna", r.opt.Manifest, "", "unreadable")
		}
	}
	seen := make(map[string]bool)
	check := func(client, path, format string) {
		key := client + "\x00" + path
		if seen[key] {
			return
		}
		seen[key] = true
		info, err := r.lstat(path)
		if errors.Is(err, fs.ErrNotExist) {
			return
		} // optional settings may be absent
		if err != nil || !info.Mode().IsRegular() || info.Size() > maxFile {
			r.add(client, path, "", "unreadable")
			return
		}
		stamp := state.HookSetting{Client: client, Path: path, Size: info.Size(), MtimeNS: info.ModTime().UnixNano()}
		if slices.Contains(prior, stamp) {
			r.hookSettings = append(r.hookSettings, stamp)
			return
		}
		data, ok, err := readFile(path, maxFile)
		if err != nil || !ok {
			r.add(client, path, "", "unreadable")
			return
		}
		before := len(r.findings)
		if r.owned(ctx, client, manifestFile{Path: path, Format: format}, bytes.TrimPrefix(data, []byte("\xEF\xBB\xBF"))) && len(r.findings) == before {
			r.hookSettings = append(r.hookSettings, stamp)
		}
	}
	for _, in := range m.Installs {
		dir, variable, format := ".claude", "CLAUDE_CONFIG_DIR", "json"
		names := []string{"settings.json", "settings.local.json"}
		switch in.Client {
		case "claude-code":
		case "codex":
			dir, variable, format = ".codex", "CODEX_HOME", "toml"
			names = []string{"config.toml"}
		default:
			continue
		}
		var dirs []string
		if r.opt.UserHome != "" {
			dirs = append(dirs, filepath.Join(r.opt.UserHome, dir))
		}
		if r.opt.Getenv != nil {
			if override := r.opt.Getenv(variable); override != "" {
				dirs = append(dirs, override)
			}
		}
		for _, f := range in.Files { // a redirected directory is where apply wrote the registration
			dirs = append(dirs, filepath.Dir(f.Path))
		}
		for _, root := range []string{project, in.ProjectRoot} {
			if root != "" {
				dirs = append(dirs, filepath.Join(root, dir))
			}
		}
		for _, base := range dirs {
			for _, name := range names {
				check(in.Client, filepath.Join(base, name), format)
			}
		}
		for _, f := range in.Files {
			if f.Format == format || format == "json" && f.Format == "jsonc" {
				check(in.Client, f.Path, f.Format)
			}
		}
	}
}

// jsonOwned reports whether the owned entry at ptr is intact: an array element with its
// value_sha256, a scalar with it, or a container Guard created that holds other owned entries
// (checked themselves, so that a user's sibling in it is not a finding).
func jsonOwned(doc JSONDoc, f manifestFile, ptr, kind, want string) bool {
	n, ok := doc(ptr)
	if !ok {
		return false
	}
	if kind == "array_element" {
		return n.Kind == "array" && slices.ContainsFunc(n.Elements, func(e []byte) bool { return jcsSHA(e) == want })
	}
	if n.Kind == "object" || n.Kind == "array" {
		for _, o := range f.Owned {
			if strings.HasPrefix(o.Pointer, ptr+"/") {
				return true
			}
		}
	}
	return jcsSHA(n.Text) == want
}

// jcsSHA is the value_sha256 of a node: the SHA-256 of the JCS form of its text.
func jcsSHA(text []byte) string {
	if text == nil {
		return ""
	}
	c, err := canon.Transform(text)
	if err != nil {
		return ""
	}
	return sha(c)
}

// segments are the hashes of Guard's TOML marker blocks (marker lines included) or of every line.
func segments(data []byte, strategy string) []string {
	lines := strings.SplitAfter(string(data), "\n")
	var out []string
	if strategy == "append_line" {
		for _, l := range lines {
			out = append(out, sha([]byte(l)), sha([]byte(strings.TrimRight(l, "\r\n"))))
		}
		return out
	}
	start := -1
	for i, l := range lines {
		switch strings.TrimRight(l, "\r\n") {
		case tomlBegin:
			start = i
		case tomlEnd:
			if start >= 0 {
				out = append(out, sha([]byte(strings.Join(lines[start:i+1], ""))))
			}
			start = -1
		}
	}
	return out
}

// binary is step 5: missing, or another hash without the channel's confirmation of an upgrade.
func (r *run) binary(ctx context.Context, path, base string) {
	info, err := os.Stat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		r.add("secruna", path, "", "binary_missing")
		return
	case err != nil || !info.Mode().IsRegular() || info.Size() > maxBinary:
		r.add("secruna", path, "", "unreadable")
		return
	case r.unchanged(path, base, 0, 0, info):
		return
	}
	sum, err := hashFile(path)
	if err != nil {
		r.add("secruna", path, "", "unreadable")
		return
	}
	if sum == base || r.opt.Upgraded != nil && r.opt.Upgraded(ctx, path) {
		r.accepted = append(r.accepted, state.AcceptedChange{Path: path, BaseSHA256: base, SHA256: sum, Size: info.Size(), MtimeNS: info.ModTime().UnixNano()})
		return
	}
	r.add("secruna", path, "", "modified")
}

// log is step 4: chain-head.json names a later seq than the last record of the log.
func (r *run) log() {
	headPath := filepath.Join(r.opt.Home, "state", "chain-head.json")
	// The shortcut: chain-head.json and its daily file have the size and nanosecond mtime they
	// had when a check found the file's last record at or after the head. Both are stamped
	// before they are read, so that a write during the check invalidates the stamp.
	head, headErr := os.Lstat(headPath)
	if headErr == nil && r.priorLog.File != "" && r.stampLog(head, r.priorLog.File) == r.priorLog {
		r.logStamp = r.priorLog
		return
	}
	data, ok, err := readHead(headPath)
	if err == nil && !ok { // no log yet, unless the head was removed with records left behind
		if last, _, err := lastSeq(r.opt.Home); err != nil || last > 0 {
			r.add("secruna", headPath, "", "removed")
		}
		return
	}
	var h struct {
		Seq  *int64 `json:"seq"`
		File string `json:"file"`
	}
	if err != nil || json.Unmarshal(data, &h) != nil || h.Seq == nil {
		r.add("secruna", headPath, "", "unreadable")
		return
	}
	// The head's own file is the newest; the directory is read only when it ends before the head.
	if h.File != "" && filepath.Base(h.File) == h.File {
		var stamp state.LogStamp
		if headErr == nil {
			stamp = r.stampLog(head, h.File)
		}
		if tail, err := readTail(filepath.Join(r.opt.Home, "events", h.File)); err == nil {
			if seq, ok := tailSeq(tail); ok && seq >= *h.Seq {
				r.logStamp = stamp
				return
			}
		}
	}
	last, torn, err := lastSeq(r.opt.Home)
	if err != nil {
		r.add("secruna", headPath, "", "unreadable")
	} else if *h.Seq > last+torn {
		r.add("secruna", headPath, "", "log_truncated")
	}
}

// stampLog is the size and mtime of chain-head.json and of its daily file; the zero stamp,
// which never matches, when either is not a regular file.
func (r *run) stampLog(head fs.FileInfo, file string) state.LogStamp {
	if file == "" || filepath.Base(file) != file || !head.Mode().IsRegular() {
		return state.LogStamp{}
	}
	daily, err := os.Lstat(filepath.Join(r.opt.Home, "events", file))
	if err != nil || !daily.Mode().IsRegular() {
		return state.LogStamp{}
	}
	return state.LogStamp{
		HeadSize: head.Size(), HeadMtimeNS: head.ModTime().UnixNano(), File: file,
		FileSize: daily.Size(), FileMtimeNS: daily.ModTime().UnixNano(),
	}
}

// lastSeq returns the seq of the last complete record of the newest daily file, or of the
// anchor when no file holds one; torn is 1 when the newest file ends in a torn line (§8.6).
func lastSeq(home string) (int64, int64, error) {
	dir := filepath.Join(home, "events")
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return 0, 0, err
	}
	var torn int64
	newest := true
	for _, e := range slices.Backward(entries) {
		if name := e.Name(); !e.Type().IsRegular() || len(name) != len("2006-01-02.jsonl") || !strings.HasSuffix(name, ".jsonl") {
			continue
		}
		tail, err := readTail(filepath.Join(dir, e.Name()))
		if err != nil {
			return 0, 0, err
		}
		if newest && len(tail) > 0 && tail[len(tail)-1] != '\n' {
			torn = 1
		}
		newest = false
		if bytes.IndexByte(tail, '\n') < 0 {
			continue
		}
		seq, ok := tailSeq(tail)
		if !ok {
			return 0, 0, errors.New("last record unreadable")
		}
		return seq, torn, nil
	}
	data, ok, err := readFile(filepath.Join(home, "state", "chain-anchor.json"), 64<<10)
	var a struct {
		Seq int64 `json:"seq"`
	}
	if err != nil || ok && json.Unmarshal(data, &a) != nil {
		return 0, 0, errors.New("anchor unreadable")
	}
	return a.Seq, torn, nil
}

// tailSeq is the seq of the last complete line of a log tail.
func tailSeq(tail []byte) (int64, bool) {
	lines := bytes.Split(tail[:bytes.LastIndexByte(tail, '\n')+1], []byte("\n"))
	var rec struct {
		Seq *int64 `json:"seq"`
	}
	if len(lines) < 2 || json.Unmarshal(lines[len(lines)-2], &rec) != nil || rec.Seq == nil {
		return 0, false
	}
	return *rec.Seq, true
}

// finish is step 6: the digest, the record when it is new or a day old, and tamper.json.
func (r *run) finish(ctx context.Context, st state.TamperState, now time.Time) (Result, error) {
	slices.SortFunc(r.findings, func(a, b schema.TamperFinding) int {
		return cmp.Or(cmp.Compare(a.Client, b.Client), cmp.Compare(a.Path, b.Path), cmp.Compare(a.Key, b.Key), cmp.Compare(a.State, b.State))
	})
	r.findings = slices.Compact(r.findings)
	res := Result{Ran: true, Findings: r.findings, Digest: EmptyDigest, Skipped: r.skipped}
	if len(r.findings) > 0 {
		b, err := json.Marshal(r.findings)
		if err != nil {
			return res, fmt.Errorf("selfprotect: digest: %w", err)
		}
		res.Digest = sha(b)
	}
	next, due := r.next(st, res.Digest, now)
	if !r.rewrite && !due && next.LastDigest == st.LastDigest && next.Log == st.Log && next.ResolvedAt.Equal(st.ResolvedAt) &&
		slices.Equal(next.Accepted, st.Accepted) && slices.Equal(next.HookSettings, st.HookSettings) {
		if err := state.TouchTamper(ctx, r.opt.Home, now); err != nil {
			return res, fmt.Errorf("selfprotect: %w", err)
		}
		return res, nil
	}
	// Only a check with something to write takes the lock. Without it the check goes on: a record
	// twice is better than tampering that a held lock hides.
	lockOptions := r.opt.LockOptions
	if lockOptions.Budget <= 0 {
		lockOptions.Budget = lockBudget
	}
	if release, err := state.LockTamper(ctx, r.opt.Home, lockOptions); err == nil {
		defer release()
	}
	current, _ := state.LoadTamper(ctx, r.opt.Home) // invalid is the zero state: the record is due
	next, due = r.next(current, res.Digest, now)
	if due && current.LastDigest == res.Digest && !current.LastEventAt.Equal(st.LastEventAt) {
		due, next.LastEventAt = false, current.LastEventAt // another check recorded it during this one
	}
	if due {
		rec, err := event.NewTamperDetected(event.Envelope{ID: r.opt.NewID(), TS: now, Version: r.opt.Version},
			schema.Tamper{Trigger: r.opt.Trigger, Findings: r.findings})
		if err == nil {
			err = r.opt.Append(ctx, rec)
		}
		if err != nil { // tamper.json unchanged: the next check records it again
			return res, fmt.Errorf("selfprotect: guard.tamper.detected not recorded: %w", err)
		}
		res.Recorded = true
	}
	if err := state.SaveTamper(ctx, r.opt.Home, next); err != nil {
		return res, fmt.Errorf("selfprotect: %w", err)
	}
	return res, nil
}

// next is tamper.json after this run when it held st before, and whether a record is due.
func (r *run) next(st state.TamperState, digest string, now time.Time) (state.TamperState, bool) {
	next := st
	next.LastCheckAt, next.Accepted, next.HookSettings, next.Log = now, r.accepted, r.hookSettings, r.logStamp
	if len(r.findings) == 0 {
		if st.LastDigest != "" {
			next.LastDigest, next.ResolvedAt = "", now
		}
		return next, false
	}
	next.LastDigest, next.ResolvedAt = digest, time.Time{}
	due := digest != st.LastDigest || now.Sub(st.LastEventAt) >= repeatAfter || now.Before(st.LastEventAt)
	if due {
		next.LastEventAt = now
	}
	return next, due
}

// readFile reads a regular file of at most limit bytes; absent is ok false and no error.
func readFile(path string, limit int64) ([]byte, bool, error) {
	f, err := os.Open(path) //nolint:gosec // G304: a designed manifest, client settings or Guard state path.
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	} else if err != nil {
		return nil, false, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, false, errors.New("not a regular file within the limit")
	}
	data := make([]byte, info.Size()) // one read: the hook's budget counts system calls
	if _, err := io.ReadFull(f, data); err != nil {
		return nil, false, err
	}
	return data, true, nil
}

// readHead reads chain-head.json, which an append may be overwriting, until two reads agree: one read
// alone can hold digits of two heads, which would be a false log_truncated.
func readHead(path string) ([]byte, bool, error) {
	const reads = 10
	var last []byte
	for i := range reads {
		data, ok, err := readFile(path, 64<<10)
		if err != nil || !ok {
			return nil, ok, err
		}
		if i > 0 && bytes.Equal(data, last) {
			return data, true, nil
		}
		last = data
	}
	return nil, false, errors.New("the head keeps changing")
}

// readTail returns at most the last maxLogTail bytes of a file.
func readTail(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: a daily file of the event log.
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	off := max(info.Size()-maxLogTail, 0)
	buf := make([]byte, info.Size()-off)
	_, err = f.ReadAt(buf, off)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return buf, nil
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path) //nolint:gosec // G304: binary.path of applied.json.
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxBinary)); err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

func sha(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}
