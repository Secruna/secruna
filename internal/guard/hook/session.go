// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/secruna/secruna/pkg/sign/keysets"
)

// Mode is the session mode of guard-runtime §5.
type Mode string

// The two session modes (event field session_mode).
const (
	ModeInteractive Mode = "interactive"
	ModeUnattended  Mode = "unattended"
)

// ModeSource names the first signal that matched (event field session_mode_source).
type ModeSource string

// The sources, in the order of the table of guard-runtime §5.
const (
	SourceEnvExplicit          ModeSource = "env_explicit"
	SourceEnvCI                ModeSource = "env_ci"
	SourceClientPermissionMode ModeSource = "client_permission_mode"
	SourceClientSessionStart   ModeSource = "client_session_start"
	SourceClientProcess        ModeSource = "client_process"
	SourceDefault              ModeSource = "default"
)

// SourceProcessUnavailable reports that signal 5 could not be assessed.
// It preserves the existing fallback mode without reporting a completed walk.
const SourceProcessUnavailable ModeSource = "process_unavailable"

const (
	maxAncestors       = 3    // guard-runtime §5 signal 5
	maxSessionRecord   = 4096 // bytes read from a session record; a larger one is unreadable
	maxComposerMode    = 64   // bytes of the client's composer_mode kept in the record
	sessionRecordPerm  = 0o600
	sessionDirPerm     = 0o700
	startedAtLayout    = "2006-01-02T15:04:05.000Z"
	cursorDigestPrefix = 16 // hexadecimal characters of the digest in the file name
)

// Session is the detected mode and the signal that decided it.
type Session struct {
	Mode   Mode
	Source ModeSource
}

// ProcessTree answers for one process of the machine. It is injected, so that
// tests use a fake; a nil tree means that signal 5 is not available (Windows,
// guard-runtime §16).
type ProcessTree interface {
	// Process returns the argument vector of pid and the pid of its parent.
	Process(ctx context.Context, pid int) (args []string, parent int, err error)
}

// SessionInputs is everything session detection reads.
type SessionInputs struct {
	Client         string                   // namespace of SessionID; required when SessionID is set
	SessionID      string                   // stable client session id; Cursor may use ConversationID instead
	Env            func(name string) string // the environment; "" for an unset variable. Never nil
	PermissionMode string                   // payload permission_mode (Claude Code, Codex); "" when absent
	Home           string                   // absolute state directory of the registration (--home)
	ConversationID string                   // Cursor conversation_id; "" when the client is not Cursor
	ParentPID      int                      // the parent of the hook process
	Processes      ProcessTree              // nil: signal 5 is not evaluated
}

// CursorSession is what the Cursor sessionStart hook records for the later
// hooks of the conversation (guard-runtime §5 note 5).
type CursorSession struct {
	ConversationID    string
	IsBackgroundAgent bool
	ComposerMode      string
	StartedAt         time.Time
}

// DetectSession evaluates the signals of guard-runtime §5 in table order.
// The session is unattended as soon as one signal says so, the source is the
// first signal that matched. With a client and stable session identity, an
// unattended marker under Home preserves the mode across later hook calls
// (SEC-28). The marker has no expiry and nothing here removes it, because a
// client can resume a session under its old id; an empty or partial marker
// counts as unattended. Missing or invalid identity or state home is
// unattended: without them a later invocation cannot recover the session's
// earlier unattended signal, so it fails closed. The same holds where the
// marker directory is read-only, because an earlier signal may have left no
// marker there; a full disk is not detected.
// A session record that exists and cannot be read counts as a match; a process
// that cannot be looked up ends signal 5 with SourceProcessUnavailable.
func DetectSession(ctx context.Context, in SessionInputs) Session {
	current := detectSessionSignals(ctx, in)
	client, id := in.Client, in.SessionID
	if id == "" && in.ConversationID != "" {
		client, id = "cursor", in.ConversationID
	}
	closed := Session{ModeUnattended, SourceClientSessionStart}
	if ctx.Err() != nil || !filepath.IsAbs(in.Home) || id == "" || len(id) > 4096 ||
		(client != "claude-code" && client != "cursor" && client != "codex") {
		return closed
	}
	dir := filepath.Join(in.Home, "state", "sessions")
	name := "unattended-" + conversationDigest(client+"\x00"+id)
	if previous, exists := readUnattended(dir, name); exists {
		return previous
	}
	if current.Mode != ModeUnattended {
		if !markerWritable(in.Home) {
			return closed
		}
		return current
	}
	if err := os.MkdirAll(dir, sessionDirPerm); err != nil {
		return closed
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return closed
	}
	defer func() { _ = root.Close() }()
	// Exclusive creation latches the first signal across processes; never overwrite or remove it.
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, sessionRecordPerm)
	if errors.Is(err, fs.ErrExist) {
		return existingMarker(dir, name)
	}
	if err != nil {
		return closed
	}
	_, writeErr := f.WriteString(string(current.Source))
	syncErr := f.Sync()
	closeErr := f.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil {
		return closed
	}
	// The directory entry is durable only after its own sync. Not every platform can sync a
	// directory; this call is unattended whether it works or not.
	if d, err := root.Open("."); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return current
}

// markerWritable reports whether the permissions let a marker be created: those of
// state/sessions, or of the nearest directory up to home that exists. It reads the
// owner's bit only, so a directory of another user is not noticed. An absent home
// has never held a session and is created by the first marker.
func markerWritable(home string) bool {
	for _, dir := range [...]string{filepath.Join("state", "sessions"), "state", "."} {
		info, err := os.Stat(filepath.Join(home, dir))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		return err == nil && info.IsDir() && info.Mode().Perm()&0o200 != 0
	}
	return true
}

// existingMarker reads the marker that exclusive creation found. A marker that vanished
// between the two steps gives the closed session, never an empty mode or source.
func existingMarker(dir, name string) Session {
	if previous, exists := readUnattended(dir, name); exists {
		return previous
	}
	return Session{ModeUnattended, SourceClientSessionStart}
}

// readUnattended reads the marker name inside dir through openRegular, so that a marker
// replaced by a link or a FIFO is unreadable (closed), not followed or waited for.
func readUnattended(dir, name string) (Session, bool) {
	closed := Session{ModeUnattended, SourceClientSessionStart}
	f, err := openRegular(filepath.Join(dir, name))
	if errors.Is(err, fs.ErrNotExist) {
		return Session{}, false
	}
	if err != nil {
		return closed, true
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, 65))
	if err != nil {
		return closed, true
	}
	source := ModeSource(raw)
	switch source {
	case SourceDefault, SourceProcessUnavailable:
		return closed, true // An interactive marker is never valid.
	case SourceEnvExplicit, SourceEnvCI, SourceClientPermissionMode, SourceClientSessionStart, SourceClientProcess:
		return Session{ModeUnattended, source}, true
	default:
		return closed, true
	}
}

// openRegular opens a session record or marker for reading. Anything but a
// regular file (a FIFO, a device, a symbolic link) is refused, and the open
// never blocks; an absent file or directory reports fs.ErrNotExist. The file is
// opened through os.Root, so that a link swapped in after the check cannot lead
// out of the directory.
func openRegular(path string) (*os.File, error) {
	errNotRegular := errors.New("session record: not a regular file")

	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}

	defer func() { _ = root.Close() }() // an opened file stays valid

	name := filepath.Base(path)

	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}

	if !info.Mode().IsRegular() {
		return nil, errNotRegular
	}

	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}

	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		_ = f.Close()

		return nil, errNotRegular
	}

	return f, nil
}

func detectSessionSignals(ctx context.Context, in SessionInputs) Session {
	// The test switch of guard-runtime §22 row 6 forces the mode, so that a
	// scripted "claude -p" run can exercise the interactive path. TestKeys is
	// a constant that is false in every build without the tag testkeys: the
	// compiler drops this block, and with it the name of the variable, from
	// every release build (SEC-7).
	if keysets.TestKeys {
		if forced, ok := sessionTestOverride(in.Env("SECRUNA_TEST_SESSION")); ok {
			return forced
		}
	}

	switch {
	case in.Env("SECRUNA_UNATTENDED") == "1":
		return Session{ModeUnattended, SourceEnvExplicit}
	case ciEnvironment(in.Env):
		return Session{ModeUnattended, SourceEnvCI}
	case in.PermissionMode == "bypassPermissions" || in.PermissionMode == "dontAsk":
		return Session{ModeUnattended, SourceClientPermissionMode}
	case in.ConversationID != "" && cursorBackgroundAgent(ctx, in.Home, in.ConversationID):
		return Session{ModeUnattended, SourceClientSessionStart}
	}

	if in.Processes != nil {
		unattended, err := clientProcessUnattended(ctx, in.Processes, in.ParentPID)
		if err != nil {
			return Session{ModeInteractive, SourceProcessUnavailable}
		}
		if unattended {
			return Session{ModeUnattended, SourceClientProcess}
		}
	}

	return Session{ModeInteractive, SourceDefault}
}

// sessionTestOverride has no environment access. Its behavior is tested in
// ordinary builds; only the compile-time testkeys branch above can enable it.
// The forced session records a source of the guard-runtime §5 table, because
// the event and action schemas accept no other: interactive is "default" (no
// unattended signal counted) and unattended is "env_explicit" (an explicit
// environment variable decided), the pair that guard explain uses as well.
func sessionTestOverride(value string) (Session, bool) {
	switch Mode(value) {
	case ModeInteractive:
		return Session{ModeInteractive, SourceDefault}, true
	case ModeUnattended:
		return Session{ModeUnattended, SourceEnvExplicit}, true
	default:
		return Session{}, false
	}
}

// ciEnvironment is signal 2.
func ciEnvironment(env func(string) string) bool {
	if ci := strings.ToLower(env("CI")); ci != "" && ci != "0" && ci != "false" {
		return true
	}

	if env("GITHUB_ACTIONS") == "true" {
		return true
	}

	for _, name := range [...]string{
		"GITLAB_CI", "BUILDKITE", "JENKINS_URL", "TF_BUILD", "CIRCLECI", "TEAMCITY_VERSION",
		"BITBUCKET_BUILD_NUMBER", "CODEBUILD_BUILD_ID",
	} {
		if env(name) != "" {
			return true
		}
	}

	return false
}

// clientProcessUnattended is signal 5: walk up to three ancestors, parent
// first, until a client is found; that client alone decides. pid 1 is an
// ancestor like any other: in a container without an init process the client
// itself is pid 1. A look-up that fails ends the walk with an error so the
// caller can distinguish an unavailable signal from a completed assessment.
// The arguments are the ones the process shows: a client that rewrites its own
// argument area can hide its options, and no other source has them.
func clientProcessUnattended(ctx context.Context, tree ProcessTree, pid int) (bool, error) {
	for range maxAncestors {
		if pid <= 0 { // above the root of the process tree: no process left
			return false, nil
		}

		args, parent, err := tree.Process(ctx, pid)
		if err != nil {
			return false, fmt.Errorf("session process lookup: %w", err)
		}
		if len(args) == 0 {
			return false, nil
		}

		switch client, options := clientCommand(args); client {
		case "claude", "cursor-agent", "agent":
			return slices.ContainsFunc(options, printOption), nil
		case "codex":
			return codexExec(options), nil
		}

		pid = parent
	}

	return false, nil
}

// clientCommand returns the base name of the program that args runs and the
// arguments of that program. Under node or bun the program is the script, for a
// client installed as a package: the first argument that is not an option. An
// argument right after an option may be the value of that option (node -r
// ./hook.js claude), so the one behind it is looked at as well.
func clientCommand(args []string) (name string, options []string) {
	name = filepath.Base(args[0])
	if name != "node" && name != "bun" {
		return name, args[1:]
	}

	for i := 1; i < len(args); i++ {
		if strings.HasPrefix(args[i], "-") {
			continue
		}

		switch script := filepath.Base(args[i]); {
		case strings.Contains(args[i], "/@anthropic-ai/claude-code/"):
			return "claude", args[i+1:]
		case strings.Contains(args[i], "/@openai/codex/"):
			return "codex", args[i+1:]
		case script == "claude" || script == "cursor-agent" || script == "agent" || script == "codex":
			return script, args[i+1:]
		case !strings.HasPrefix(args[i-1], "-"):
			return name, nil // the script, and not a client
		}
	}

	return name, nil
}

// printOption reports whether arg is -p or --print, also with an attached value
// (--print=x) or among combined short options (-cp). A value attached to
// another short option (-dapi) can look like the latter: that errs towards
// unattended.
func printOption(arg string) bool {
	if arg == "--print" || strings.HasPrefix(arg, "--print=") {
		return true
	}

	letters, short := strings.CutPrefix(arg, "-")
	notLetter := func(r rune) bool { return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') }

	return short && strings.Contains(letters, "p") && !strings.ContainsFunc(letters, notLetter)
}

// codexExec reports whether the first non-option argument of a codex command
// line is exec. An argument right after an option written without "=" may be
// that option's value (codex -m o3 exec), so it is passed over. Where a flag
// takes no value this reads one argument too far, which can only find exec
// where there is none (unattended), never miss it (interactive).
func codexExec(args []string) bool {
	maybeValue := false

	for _, a := range args {
		switch {
		case a == "exec":
			return true
		case strings.HasPrefix(a, "-"):
			maybeValue = !strings.Contains(a, "=")
		case maybeValue:
			maybeValue = false
		default:
			return false
		}
	}

	return false
}

// cursorSessionPath is state/sessions/cursor-<sha256(conversation_id)[:16]>.json under home.
func cursorSessionPath(home, conversationID string) string {
	return filepath.Join(home, "state", "sessions", "cursor-"+conversationDigest(conversationID)[:cursorDigestPrefix]+".json")
}

func conversationDigest(conversationID string) string {
	sum := sha256.Sum256([]byte(conversationID))

	return hex.EncodeToString(sum[:])
}

// cursorBackgroundAgent is signal 4. An absent record is no signal. A record
// that exists and does not say "is_background_agent": false in a readable way
// is a match: an unreadable record never yields an interactive session.
func cursorBackgroundAgent(ctx context.Context, home, conversationID string) bool {
	if ctx.Err() != nil || !filepath.IsAbs(home) {
		return true
	}

	f, err := openRegular(cursorSessionPath(home, conversationID))
	if errors.Is(err, fs.ErrNotExist) {
		return false
	}

	if err != nil {
		return true
	}

	defer func() { _ = f.Close() }() // read-only: nothing to lose on close

	data, err := io.ReadAll(io.LimitReader(f, maxSessionRecord+1))
	if err != nil || len(data) > maxSessionRecord {
		return true
	}

	var rec struct {
		IsBackgroundAgent *bool `json:"is_background_agent"`
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&rec); err != nil || rec.IsBackgroundAgent == nil {
		return true
	}

	if _, err := dec.Token(); !errors.Is(err, io.EOF) { // anything after the one value
		return true
	}

	return *rec.IsBackgroundAgent
}

// WriteCursorSession writes the session record of a Cursor conversation
// atomically: a temporary file in state/sessions, written, synced and published
// by link (false, only when absent) or rename (true). The sessionStart hook calls
// it; every later hook of the conversation reads it through DetectSession. It holds the
// digest of the conversation id, never the id. The record is one-way (SEC-28):
// when the record already there counts as a background agent (it says true, or
// it cannot be read), the new record says true whatever the client reported.
func WriteCursorSession(ctx context.Context, home string, s CursorSession) (err error) {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("write cursor session record: %w", err)
	}

	if !filepath.IsAbs(home) {
		return errors.New("write cursor session record: home must be absolute")
	}

	if s.ConversationID == "" {
		return errors.New("write cursor session record: no conversation id")
	}

	if !s.IsBackgroundAgent && cursorBackgroundAgent(ctx, home, s.ConversationID) {
		s.IsBackgroundAgent = true
	}

	data, err := json.Marshal(struct {
		Client               string `json:"client"`
		ConversationIDSHA256 string `json:"conversation_id_sha256"`
		IsBackgroundAgent    bool   `json:"is_background_agent"`
		ComposerMode         string `json:"composer_mode"`
		StartedAt            string `json:"started_at"`
	}{
		Client:               "cursor",
		ConversationIDSHA256: conversationDigest(s.ConversationID),
		IsBackgroundAgent:    s.IsBackgroundAgent,
		ComposerMode:         s.ComposerMode[:min(len(s.ComposerMode), maxComposerMode)],
		StartedAt:            s.StartedAt.UTC().Format(startedAtLayout),
	})
	if err != nil {
		return fmt.Errorf("write cursor session record: %w", err)
	}

	path := cursorSessionPath(home, s.ConversationID)
	if err := os.MkdirAll(filepath.Dir(path), sessionDirPerm); err != nil {
		return fmt.Errorf("write cursor session record: %w", err)
	}

	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("write cursor session record: %w", err)
	}

	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()

	if _, err := tmp.Write(append(data, '\n')); err != nil {
		return fmt.Errorf("write cursor session record: %w", err)
	}

	if err := tmp.Chmod(sessionRecordPerm); err != nil {
		return fmt.Errorf("write cursor session record: %w", err)
	}

	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("write cursor session record: %w", err)
	}

	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write cursor session record: %w", err)
	}

	return publishCursorSession(ctx, tmp.Name(), path, s.IsBackgroundAgent)
}

func publishCursorSession(ctx context.Context, tmp, path string, background bool) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("write cursor session record: %w", err)
	}

	if !background {
		// A false writer must never replace a record, even when it prepared
		// its file before a concurrent true writer published. Linking a
		// complete file creates the record atomically only when absent.
		if err := os.Link(tmp, path); err != nil && !errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("write cursor session record: %w", err)
		}

		if err := os.Remove(tmp); err != nil {
			return fmt.Errorf("write cursor session record: %w", err)
		}

		return nil
	}

	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("write cursor session record: %w", err)
	}

	return nil
}

// parseProcStatParent returns the parent pid from the content of
// /proc/<pid>/stat: "pid (comm) state ppid ...". The command name can hold
// spaces and parentheses, so the fields are counted after the last ")". It is
// used by the Linux process tree and kept here to be tested on every platform.
func parseProcStatParent(stat []byte) (int, error) {
	end := bytes.LastIndexByte(stat, ')')
	if end < 0 {
		return 0, errors.New("proc stat: no command name")
	}

	fields := bytes.Fields(stat[end+1:])
	if len(fields) < 2 {
		return 0, errors.New("proc stat: no parent field")
	}

	parent, err := strconv.Atoi(string(fields[1]))
	if err != nil || parent < 0 {
		return 0, errors.New("proc stat: parent is not a process id")
	}

	return parent, nil
}

// parseProcArgs2 reads the argument vector from a kern.procargs2 buffer:
// argc, the executable path, NUL padding, then argc NUL-terminated strings.
// The kernel pads the path to a multiple of the pointer size (eight bytes),
// so the padding is skipped by length, not by content: an empty argument at
// the start is kept, and the environment behind the arguments is never read.
// It is used by the macOS process tree and kept here to be tested on every
// platform.
func parseProcArgs2(buf []byte) ([]string, error) {
	const argcSize, align = 4, 8

	if len(buf) < argcSize {
		return nil, errors.New("process tree: short argument area")
	}

	argc := int(binary.LittleEndian.Uint32(buf))
	rest := buf[argcSize:]

	end := bytes.IndexByte(rest, 0) // the executable path
	if argc <= 0 || argc > len(rest) || end < 0 {
		return nil, errors.New("process tree: malformed argument area")
	}

	start := (end + align) &^ (align - 1)
	if start > len(rest) || bytes.Count(rest[end:start], []byte{0}) != start-end {
		return nil, errors.New("process tree: malformed argument area")
	}

	rest = rest[start:]
	args := make([]string, 0, argc)

	for range argc {
		end := bytes.IndexByte(rest, 0)
		if end < 0 {
			return nil, errors.New("process tree: malformed argument area")
		}

		args = append(args, string(rest[:end]))
		rest = rest[end+1:]
	}

	return args, nil
}

// splitArgs splits a NUL-separated argument vector (/proc/<pid>/cmdline). One
// terminating NUL is dropped; an empty argument inside the vector is kept.
func splitArgs(raw []byte) []string {
	raw = bytes.TrimSuffix(raw, []byte{0})
	if len(raw) == 0 {
		return nil
	}

	return strings.Split(string(raw), "\x00")
}
