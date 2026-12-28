// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/secruna/secruna/internal/guard/adapters/cursor"
	"github.com/secruna/secruna/pkg/action"
)

// Limits of the import (guard-runtime §20.4 item 1).
const (
	maxImportLine   = 16 << 20 // one transcript or log line
	maxImported     = 200000   // payloads per corpus
	maxImportFiles  = 100000   // transcript and log files read
	importDirPerm   = 0o700
	importFilePerm  = 0o600
	sourceClaude    = "claude-transcripts"
	sourceGuardLog  = "guard-log"
	defaultPermMode = "default"
	unknownServer   = "<unknown>" // the log's name of an MCP server that the payload did not name

	// repositoryMember is the corpus member that holds the remote and the root of the call's
	// repository. It is not part of the hook payload: replay takes it out.
	repositoryMember = "benchhook_repository"
)

// errTooManyFiles refuses a source with more files than its limit; its text names no path.
var errTooManyFiles = errors.New("too many input files")

// eventName is a native event name that can be a directory of the corpus.
var eventName = regexp.MustCompile(`^[A-Za-z]{1,64}$`)

// corpusWriter writes one payload per file: <dir>/<client>/<event>/<UTC date>-<hash>.json. The
// name carries the original call's UTC date, which replay groups by; the hash makes a repeated
// import idempotent.
type corpusWriter struct {
	dir       string
	n         int
	skipped   int
	perClient map[string]int
	seen      map[[2]string]bool
}

func (w *corpusWriter) emit(client, event string, ts time.Time, payload map[string]any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return errors.New("cannot encode a payload")
	}

	key, err := corpusCallKey(client, raw)
	if err != nil {
		return err
	}

	if w.seen == nil {
		seen := map[[2]string]bool{}
		if err := visitCorpus(w.dir, func(_ call, key [2]string) {
			seen[key] = true
		}); err != nil {
			return err
		}
		w.seen = seen
	}

	// Retain the first copy, including its original date and review ID. Payload differences
	// (redaction, permission mode, JSON ordering) do not make a second distinct call.
	if w.seen[key] {
		w.skipped++
		return nil
	}
	if len(w.seen) >= maxImported {
		return fmt.Errorf("more than %d payloads", maxImported)
	}

	sum := sha256.Sum256([]byte(client + "\x00" + event + "\x00" + string(raw)))
	dir := filepath.Join(w.dir, client, event)

	if err := os.MkdirAll(dir, importDirPerm); err != nil {
		return errors.New("cannot create a corpus directory")
	}

	name := ts.UTC().Format(time.DateOnly) + "-" + hex.EncodeToString(sum[:8]) + ".json"
	if err := os.WriteFile(filepath.Join(dir, name), raw, importFilePerm); err != nil {
		return errors.New("cannot write a corpus file")
	}

	w.n++
	w.perClient[client]++
	w.seen[key] = true

	return nil
}

// insideWorkTree reports whether dir, or the directory it would be created in, lies inside a git
// work tree: a .git directory or file in it or any parent (also after resolving symbolic links),
// a bare git directory with an index in a parent (a work tree given by --work-tree, as in the
// common dotfiles setup), GIT_WORK_TREE, or GIT_DIR (git then takes any directory it runs in as
// the work tree). A parent that cannot be inspected counts as inside: the corpus is never written there.
func insideWorkTree(dir string, getenv func(string) string) bool {
	abs, err := filepath.Abs(dir)
	if err != nil || (getenv("GIT_DIR") != "" && getenv("GIT_WORK_TREE") == "") {
		return true
	}

	existing := abs
	for _, err := os.Stat(existing); err != nil && filepath.Dir(existing) != existing; _, err = os.Stat(existing) {
		existing = filepath.Dir(existing)
	}

	resolved, err := filepath.EvalSymlinks(existing)
	if err != nil {
		return true
	}

	for _, start := range []string{abs, resolved} {
		if wt := getenv("GIT_WORK_TREE"); wt != "" && within(start, wt) {
			return true
		}

		for p := start; ; p = filepath.Dir(p) {
			if _, err := os.Lstat(filepath.Join(p, ".git")); err == nil || !errors.Is(err, fs.ErrNotExist) || hasBareWorkTree(p) {
				return true
			}

			if filepath.Dir(p) == p {
				break
			}
		}
	}

	return false
}

// within reports whether p is root or lies under it.
func within(p, root string) bool {
	rel, err := filepath.Rel(root, p)
	return err != nil || rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

// hasBareWorkTree reports whether a directory directly under p is a git directory (HEAD, objects)
// with an index: a bare repository that has been used with a work tree, which p then most likely is.
func hasBareWorkTree(p string) bool {
	entries, err := os.ReadDir(p)
	if err != nil {
		return false // an unreadable parent cannot be a work tree that git uses either
	}

	for _, e := range entries {
		g := filepath.Join(p, e.Name())
		if !e.IsDir() || !isDir(filepath.Join(g, "objects")) {
			continue
		}

		if _, err := os.Stat(filepath.Join(g, "HEAD")); err != nil {
			continue
		}

		if _, err := os.Stat(filepath.Join(g, "index")); err == nil {
			return true
		}
	}

	return false
}

// scanLines calls line for every line of name; a line longer than maxImportLine ends the file.
func scanLines(name string, line func([]byte)) error {
	f, err := os.Open(name) //nolint:gosec // G304: a transcript or log file under the directory the operator names
	if err != nil {
		return errors.New("cannot open an input file")
	}
	defer func() { _ = f.Close() }()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), maxImportLine)

	for sc.Scan() {
		line(sc.Bytes())
	}

	return sc.Err()
}

// addRepository records the repository of the call in the payload p, so that replay can find another
// checkout of it when the working directory is gone. A repository without a usable remote cannot be
// recognised later and is not recorded.
func addRepository(p map[string]any, remote, root string) {
	if remote != "" && remote != action.RemoteLocal && remote != action.RemoteNone && root != "" {
		p[repositoryMember] = map[string]string{"remote": remote, "root": root}
	}
}

// transcriptFiles lists the *.jsonl files under root, recursively, and refuses more than limit.
func transcriptFiles(root string, limit int) ([]string, error) {
	var files []string

	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if d.Type().IsRegular() && strings.HasSuffix(p, ".jsonl") {
			if files = append(files, p); len(files) > limit {
				return errTooManyFiles
			}
		}

		return nil
	})
	if errors.Is(err, errTooManyFiles) {
		return nil, errTooManyFiles
	}

	if err != nil {
		return nil, errors.New("cannot read the transcript directory") // the walk error names a path
	}

	return files, nil
}

// importTranscripts converts every tool_use of the assistant records of the Claude Code session
// transcripts under root (*.jsonl, recursively) into a PreToolUse payload with the permission mode
// the transcript last stated, or default before any. A transcript does not name the repository: it is
// read from the working directory, and is unknown when that no longer exists. A record without a valid time stamp, an
// unparsable line and an overlong file are skipped and counted.
func importTranscripts(root string, w *corpusWriter) error {
	files, err := transcriptFiles(root, maxImportFiles)
	if err != nil {
		return err
	}

	var emitErr error

	for _, name := range files {
		mode := defaultPermMode

		err := scanLines(name, func(raw []byte) {
			var rec struct {
				Type           string `json:"type"`
				Timestamp      string `json:"timestamp"`
				SessionID      string `json:"sessionId"`
				CWD            string `json:"cwd"`
				PermissionMode string `json:"permissionMode"`
				Message        struct {
					Content json.RawMessage `json:"content"`
				} `json:"message"`
			}
			if json.Unmarshal(raw, &rec) != nil {
				w.skipped++
				return
			}

			mode = cmp.Or(rec.PermissionMode, mode)

			var items []struct {
				Type  string          `json:"type"`
				ID    string          `json:"id"`
				Name  string          `json:"name"`
				Input json.RawMessage `json:"input"`
			}
			if rec.Type != "assistant" || json.Unmarshal(rec.Message.Content, &items) != nil {
				return
			}

			for _, it := range items {
				if it.Type != "tool_use" {
					continue
				}

				ts, err := time.Parse(time.RFC3339Nano, rec.Timestamp)
				if err != nil || emitErr != nil {
					w.skipped++
					continue
				}

				p := map[string]any{
					"session_id": rec.SessionID, "cwd": rec.CWD, "permission_mode": mode,
					"hook_event_name": "PreToolUse", "tool_name": it.Name, "tool_input": it.Input, "tool_use_id": it.ID,
				}
				if isDir(rec.CWD) {
					repo := action.RepoIdentity(rec.CWD)
					addRepository(p, repo.Remote, repo.Root)
				}

				emitErr = w.emit("claude-code", "PreToolUse", ts, p)
			}
		})
		if err != nil {
			w.skipped++
		}

		if emitErr != nil {
			return emitErr
		}
	}

	return nil
}

// knownClient reports whether c is a client whose hook replay can drive.
func knownClient(c string) bool {
	return slices.Contains([]string{"claude-code", "codex", "cursor"}, c)
}

// guardLogFiles lists the event log files of home and refuses more than limit.
func guardLogFiles(home string, limit int) ([]string, error) {
	files, err := filepath.Glob(filepath.Join(home, "events", "*.jsonl"))
	if err != nil {
		return nil, errors.New("cannot list the guard log")
	}

	if len(files) > limit {
		return nil, errTooManyFiles
	}

	return files, nil
}

// cursorPayload turns the generic payload p of a Cursor record into the shape of its native event,
// with the members the Cursor adapter reads. args is the recorded action input: tool_input, or for
// beforeShellExecution and beforeReadFile an object of the payload's own members. The log has no
// generation_id, and no tool_use_id for the specific events: the call's identity stands in for
// both. It has no workspace_roots either: the working directory, which beforeMCPExecution and
// beforeReadFile take from there, is the only root. nil means that the record lacks a member its
// event needs, or that the event is not one Guard decides.
func cursorPayload(p map[string]any, args, server string) map[string]any {
	var in map[string]json.RawMessage
	cwd, _ := p["cwd"].(string)
	if json.Unmarshal([]byte(args), &in) != nil || in == nil || cwd == "" || p["tool_use_id"] == "" {
		return nil
	}

	str := func(key string) string {
		var s string
		_ = json.Unmarshal(in[key], &s) // absent or not a string: empty

		return s
	}

	out := map[string]any{
		"hook_event_name": p["hook_event_name"], "conversation_id": p["session_id"], "generation_id": p["tool_use_id"],
		"tool_use_id": p["tool_use_id"], "workspace_roots": []string{cwd},
	}

	switch p["hook_event_name"] {
	case cursor.EventPreToolUse:
		maps.Copy(out, p)
	case cursor.EventBeforeShell:
		if out["command"], out["cwd"] = str("command"), cmp.Or(str("cwd"), cwd); out["command"] == "" {
			return nil
		}
	case cursor.EventBeforeMCP:
		tool, _ := p["tool_name"].(string)
		if tool = strings.TrimPrefix(tool, "MCP:"); tool == "" {
			return nil
		}

		out["tool_name"], out["tool_input"] = tool, args
		if server != "" && server != unknownServer {
			out["mcp_server_name"] = server
		}
	case cursor.EventBeforeReadFile:
		if out["file_path"] = str("file_path"); out["file_path"] == "" {
			return nil
		}

		if at, ok := in["attachments"]; ok {
			out["attachments"] = at
		}
	default:
		return nil
	}

	return out
}

// importGuardLog converts the observe-mode guard.decision records of $SECRUNA_HOME/events/*.jsonl
// that carry the tool input at full detail (local.level full, local.args_redacted not truncated)
// into hook payloads of their client and native event (cursorPayload for Cursor). Other decision
// records are skipped and counted.
func importGuardLog(home string, w *corpusWriter) error {
	files, err := guardLogFiles(home, maxImportFiles)
	if err != nil {
		return err
	}

	var emitErr error

	for _, name := range files {
		err := scanLines(name, func(raw []byte) {
			var rec struct {
				ID             string `json:"id"`
				Type           string `json:"type"`
				Mode           string `json:"mode"`
				TS             string `json:"ts"`
				Client         string `json:"client"`
				NativeEvent    string `json:"native_event"`
				NativeTool     string `json:"native_tool"`
				ToolUseID      string `json:"tool_use_id"`
				SessionID      string `json:"session_id"`
				PermissionMode string `json:"client_permission_mode"`
				MCP            struct {
					Server string `json:"server"`
				} `json:"mcp"`
				Repo struct {
					Remote string `json:"remote"`
				} `json:"repo"`
				Local *struct {
					Level     string `json:"level"`
					Args      string `json:"args_redacted"`
					Truncated bool   `json:"args_truncated"`
					PathsAbs  struct {
						CWD      string `json:"cwd"`
						RepoRoot string `json:"repo_root"`
					} `json:"paths_abs"`
				} `json:"local"`
			}
			if json.Unmarshal(raw, &rec) != nil {
				w.skipped++
				return
			}

			if rec.Type != "guard.decision" {
				return
			}

			ts, err := time.Parse(time.RFC3339Nano, rec.TS)
			if err != nil || emitErr != nil || rec.Mode != "observe" || rec.Local == nil || rec.Local.Level != "full" ||
				rec.Local.Truncated || !json.Valid([]byte(rec.Local.Args)) || !knownClient(rec.Client) || !eventName.MatchString(rec.NativeEvent) {
				w.skipped++
				return
			}

			mode := rec.PermissionMode
			if mode == "" {
				mode = defaultPermMode
			}

			p := map[string]any{
				"session_id": rec.SessionID, "cwd": rec.Local.PathsAbs.CWD, "permission_mode": mode,
				"hook_event_name": rec.NativeEvent, "tool_name": rec.NativeTool, "tool_input": json.RawMessage(rec.Local.Args),
				"tool_use_id": rec.ToolUseID,
			}
			if rec.Client == "cursor" {
				p["tool_use_id"] = cmp.Or(rec.ToolUseID, rec.ID)
				if p = cursorPayload(p, rec.Local.Args, rec.MCP.Server); p == nil {
					w.skipped++
					return
				}
			}

			addRepository(p, rec.Repo.Remote, rec.Local.PathsAbs.RepoRoot)

			emitErr = w.emit(rec.Client, rec.NativeEvent, ts, p)
		})
		if err != nil {
			w.skipped++
		}

		if emitErr != nil {
			return emitErr
		}
	}

	return nil
}

// importCmd is `benchhook import --from claude-transcripts --from guard-log [--out DIR]`
// (guard-runtime §20.4 item 1). The corpus is Content (PRD §6.1): an --out inside a git work
// tree is refused with exit code 2. Only counts are printed, never a command or a path.
func importCmd(args []string, stdout, stderr io.Writer) int {
	userHome, _ := os.UserHomeDir()
	guardHome := os.Getenv("SECRUNA_HOME")

	if guardHome == "" {
		guardHome = filepath.Join(userHome, ".secruna")
	}

	fset := flag.NewFlagSet("import", flag.ContinueOnError)
	fset.SetOutput(stderr)

	var from []string

	fset.Func("from", "claude-transcripts or guard-log (repeatable)", func(v string) error {
		if v != sourceClaude && v != sourceGuardLog {
			return errors.New("--from is claude-transcripts or guard-log")
		}

		from = append(from, v)

		return nil
	})
	transcripts := fset.String("transcripts", filepath.Join(userHome, ".claude", "projects"), "Claude Code transcript directory")
	logHome := fset.String("guard-home", guardHome, "the SECRUNA_HOME whose observe-mode log (full detail) is imported")
	out := fset.String("out", filepath.Join(userHome, ".secruna-bench", "corpus"), "corpus directory, outside every repository")

	if err := fset.Parse(args); err != nil || fset.NArg() != 0 || len(from) == 0 {
		return fail(stderr, exitUsage, "import: --from claude-transcripts and/or --from guard-log is required")
	}

	if insideWorkTree(*out, os.Getenv) {
		return fail(stderr, exitUsage, "import: --out is inside a git work tree; the corpus is Content and is never committed")
	}

	w := &corpusWriter{dir: *out, perClient: map[string]int{}}

	for _, src := range from {
		var err error
		if src == sourceClaude {
			err = importTranscripts(*transcripts, w)
		} else {
			err = importGuardLog(*logHome, w)
		}

		if err != nil {
			return fail(stderr, exitFail, "import: %s: %v", src, err)
		}
	}

	clients := make([]string, 0, len(w.perClient))
	for c, n := range w.perClient {
		clients = append(clients, fmt.Sprintf("%s %d", c, n))
	}

	slices.Sort(clients)

	if _, err := fmt.Fprintf(stdout, "imported %d payloads (%s), skipped %d\n", w.n, strings.Join(clients, ", "), w.skipped); err != nil {
		return exitInternal
	}

	return exitOK
}
