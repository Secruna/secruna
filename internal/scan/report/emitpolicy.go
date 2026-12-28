// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/secruna/secruna/pkg/classify"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/secrets"
)

// ErrEmitPolicy is returned when no starter policy can be emitted: the version or the
// scan date is missing or malformed, or the generated document does not validate. Its
// text never carries a value of the inventory.
var ErrEmitPolicy = errors.New("report: cannot emit a starter policy")

// ErrEmitInUnit is returned by WriteEmitPolicy for a path inside a scanned unit that the
// user did not name as such, or a path or unit root that cannot be resolved. It is
// returned together with ErrEmitPolicy and never carries the path.
var ErrEmitInUnit = errors.New("the path is inside a scanned unit or cannot be resolved")

// Limits of the starter policy: those of the policy schema for servers and tools, and
// the size of a script that ScriptPublishTooling reads.
const (
	maxEmitServers = 100
	maxEmitTools   = 200
	maxScriptBytes = 1 << 20
	maxScriptLine  = 4096
	// maxStatementLines and maxRereadBytes bound the search for the end of a statement in a
	// script that pkg/classify does not read as a whole.
	maxStatementLines = 64
	maxRereadBytes    = 2 << 20
	maxIDBase         = 60
	// defaultCheckTool is the tool name the embedded test of a server default calls.
	defaultCheckTool = "starter-default-check"
)

// emitPatterns are the forms a value must have to be copied into the policy. Anything
// else is left out and counted in a comment, never written.
type emitPatterns struct {
	serverName, toolName, launchID, word, label, source, version, date *regexp.Regexp
	idUnsafe, nameUnsafe                                               *regexp.Regexp
}

// emitForms compiles the forms on first use, not at initialisation (guard-runtime §2.1
// rule 3).
var emitForms = sync.OnceValues(func() (*emitPatterns, error) { //nolint:gochecknoglobals // immutable, compiled once
	return &emitPatterns{
		serverName: regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`),
		toolName:   regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`), // no glob characters
		launchID:   regexp.MustCompile(`^sl1:[0-9a-hjkmnp-tv-z]{26}$`),
		word:       regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`),
		label:      regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`),
		source:     regexp.MustCompile(`^[A-Za-z0-9._/@+-]{1,120}$`),
		version:    regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.+-]{1,64})?$`),
		date:       regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`),
		idUnsafe:   regexp.MustCompile(`[^a-z0-9]+`),
		nameUnsafe: regexp.MustCompile(`[^a-z0-9._-]+`),
	}, nil
})

// forms returns the compiled forms.
func forms() *emitPatterns {
	f, _ := emitForms() // the error is always nil
	return f
}

// IntrospectedTool is one tool that MCP introspection listed for the server Server with
// the launch identity LaunchID, with its self-declared annotations (nil: not declared).
type IntrospectedTool struct {
	Server, LaunchID, Name        string
	ReadOnlyHint, DestructiveHint *bool
}

// PublishTool is one record of inventory.publish_tooling: a command of a repository
// script that pkg/classify classifies as publish. Program and sub-command only.
type PublishTool struct {
	Unit       string   `json:"unit"`
	Program    string   `json:"program"`
	Subcommand string   `json:"subcommand,omitempty"`
	Sources    []string `json:"sources"`
}

// EmitPolicyInput is the inventory EmitPolicy reads (scan-engine §9). Servers are the
// MCP records of the unit (all clients and scopes; for --scope user, the user unit);
// Version is the Secruna version and ScanDate the scan date as YYYY-MM-DD.
type EmitPolicyInput struct {
	Unit, Version, ScanDate string
	Servers                 []MCPServerRecord
	Tools                   []IntrospectedTool
	Publish                 []PublishTool
}

// copyable reports whether s has the form re and does not look like a secret.
func copyable(s string, re *regexp.Regexp) bool {
	return re.MatchString(s) && len(secrets.Detect(s, "")) == 0
}

// scopeRank is the client precedence of a scope: local over project over user (the
// SCN-507 order); other scopes rank last.
func scopeRank(s string) int {
	return map[string]int{"user": 1, "project": 2, "local": 3}[s]
}

type starterServer struct {
	name, identity string
	unpinned       bool
	others         []string // "<launch_id> (<client>, <scope>)" of the other definitions
	noID           int      // other definitions without a usable launch identity
	auto           []string // tool names whose annotations say read-only and not destructive
	// autoUnnamed and autoOver count the tools that would be auto but are left out: no safe
	// form for the name, and over maxEmitTools.
	autoUnnamed, autoOver int
}

type publishRule struct {
	id, program, sub, source string
}

// EmitPolicy returns the starter Guard policy of scan-engine §9 for the inventory: observe
// mode, the PR-4 defaults with every blocked replaced by ask, one registry entry per MCP
// server name with default ask, one Ask rule per publish command, and one embedded test per
// rule and per server default. Keys and entries are in a fixed order. Of the inventory it
// copies only server names, tool names, launch identities, programs and sub-commands, each
// only when it has a safe form and does not look like a secret. The document is validated
// with pkg/policy before it is returned; a document that does not validate is an error.
func EmitPolicy(in EmitPolicyInput) ([]byte, error) {
	if !forms().version.MatchString(in.Version) || !forms().date.MatchString(in.ScanDate) {
		return nil, fmt.Errorf("%w: no valid version or scan date", ErrEmitPolicy)
	}

	servers, unnamed, over := starterServers(in)
	rules, dropped := publishRules(in.Publish)

	var b strings.Builder

	b.WriteString("# Starter Guard policy generated from a Secruna scan inventory.\n")
	b.WriteString("# It starts in observe mode: review it, then set mode: enforce.\n")
	fmt.Fprintf(&b, "version: 1\nname: %s\n", strconv.Quote("starter-"+unitName(in.Unit)))
	fmt.Fprintf(&b, "description: %s\nmode: observe\n\n", strconv.Quote(fmt.Sprintf(
		"Starter policy from secruna scan --emit-policy: Secruna %s, scan date %s. Review it before switching to enforce.",
		in.Version, in.ScanDate)))
	b.WriteString("defaults:\n" +
		"  # The product defaults, with outbound shell commands at ask instead of blocked.\n" +
		"  shell: { read: auto, local: auto, publish: ask, outbound: ask, unknown: ask }\n" +
		"  file_read: { in_workspace: auto, elsewhere: ask }\n" +
		"  file_write: { in_workspace: auto, elsewhere: ask }\n" +
		"  net_fetch: ask\n  subagent: auto\n  other: ask\n\n")
	b.WriteString(registryText(servers, unnamed, over) + rulesText(rules, dropped) + testsText(servers, rules))

	return validStarter([]byte(b.String()))
}

// validStarter returns data when it validates as a policy, and otherwise ErrEmitPolicy with
// the number of errors and failed tests and nothing of the document.
func validStarter(data []byte) ([]byte, error) {
	res := policy.Validate([]policy.Input{{Data: data, File: "starter policy", Layer: policy.LayerUser}},
		policy.CheckOptions{Merge: policy.MergeOptions{RepoTrusted: true}})
	if !res.Valid {
		return nil, fmt.Errorf("%w: the generated policy does not validate (%d errors, %d failed tests)",
			ErrEmitPolicy, res.Errors, res.TestsFailed)
	}

	return data, nil
}

// unitName is the unit id in the form of a policy name, or workstation.
func unitName(unit string) string {
	if unit == "" || unit == "user" {
		return "workstation"
	}

	s := forms().nameUnsafe.ReplaceAllString(strings.ToLower(unit), "-")
	s = strings.Trim(s, "-._")
	s = strings.TrimRight(s[:min(len(s), 64-len("starter-"))], "-._")

	return cmp.Or(s, "workstation")
}

// starterServers groups the records by name, picks the client precedence winner of each
// name, and returns the entries sorted by name with the number of records whose name has no
// safe form and the number of names over maxEmitServers.
func starterServers(in EmitPolicyInput) (out []starterServer, unnamed, over int) {
	byName := map[string][]MCPServerRecord{}

	for _, r := range in.Servers {
		if !copyable(r.Name, forms().serverName) {
			unnamed++
			continue
		}

		byName[r.Name] = append(byName[r.Name], r)
	}

	for _, name := range slices.Sorted(mapKeys(byName)) {
		recs := byName[name]
		slices.SortFunc(recs, func(x, y MCPServerRecord) int {
			return cmp.Or(cmp.Compare(scopeRank(y.Scope), scopeRank(x.Scope)), strings.Compare(x.Client, y.Client),
				strings.Compare(x.LaunchID, y.LaunchID), strings.Compare(x.Scope, y.Scope))
		})

		win := recs[0]
		s := starterServer{name: name, unpinned: win.Pinned != nil && !*win.Pinned}

		if forms().launchID.MatchString(win.LaunchID) {
			s.identity = win.LaunchID
		}

		for _, r := range recs[1:] {
			if !forms().launchID.MatchString(r.LaunchID) {
				s.noID++
				continue
			}

			if r.LaunchID == win.LaunchID {
				continue
			}

			o := fmt.Sprintf("%s (%s, %s)", r.LaunchID, label(r.Client), label(r.Scope))
			if !slices.Contains(s.others, o) {
				s.others = append(s.others, o)
			}
		}

		s.auto, s.autoUnnamed, s.autoOver = autoTools(in.Tools, name, s.identity)
		out = append(out, s)
	}

	n := min(len(out), maxEmitServers)

	return out[:n], unnamed, len(out) - n
}

func label(s string) string {
	if forms().label.MatchString(s) {
		return s
	}

	return "unknown"
}

// autoTools returns the sorted tool names of the server with the identity whose
// annotations declare readOnlyHint true and destructiveHint false. Without an identity
// no tool is auto: a name alone does not say which server declared the annotations. It also
// returns the number of such tools whose name has no safe form and the number over
// maxEmitTools.
func autoTools(tools []IntrospectedTool, name, identity string) (out []string, unnamed, over int) {
	for _, t := range tools {
		if identity == "" || t.Server != name || t.LaunchID != identity ||
			t.ReadOnlyHint == nil || !*t.ReadOnlyHint || t.DestructiveHint == nil || *t.DestructiveHint {
			continue
		}

		switch {
		case !copyable(t.Name, forms().toolName):
			unnamed++
		case !slices.Contains(out, t.Name):
			out = append(out, t.Name)
		}
	}

	slices.Sort(out)

	n := min(len(out), maxEmitTools)

	return out[:n], unnamed, len(out) - n
}

// publishRules returns one rule per (program, sub-command) that pkg/classify classifies as
// publish with that program and sub-command, sorted, with unique ids, and the number of
// records left out.
func publishRules(tools []PublishTool) ([]publishRule, int) {
	table, err := classify.Builtin()
	if err != nil {
		return nil, len(tools)
	}

	sources := map[[2]string][]string{}
	dropped := 0

	for _, p := range tools {
		key := [2]string{p.Program, p.Subcommand}
		if _, seen := sources[key]; !seen && !publishCommand(table, p.Program, p.Subcommand) {
			dropped++
			continue
		}

		for _, src := range p.Sources {
			if copyable(src, forms().source) {
				sources[key] = append(sources[key], src)
			}
		}

		if sources[key] == nil {
			sources[key] = []string{}
		}
	}

	keys := slices.SortedFunc(mapKeys(sources), func(x, y [2]string) int {
		return cmp.Or(strings.Compare(x[0], y[0]), strings.Compare(x[1], y[1]))
	})
	ids := map[string]bool{}

	var out []publishRule

	for _, k := range keys {
		base := "ask-" + slug(k[0])
		if k[1] != "" {
			base += "-" + slug(k[1])
		}

		base = strings.TrimRight(base[:min(len(base), maxIDBase)], "-")
		id := base

		for n := 2; ids[id]; n++ {
			id = base + "-" + strconv.Itoa(n)
		}

		ids[id] = true
		src := slices.Min(append(sources[k], "~")) // "~" sorts after every copyable path

		out = append(out, publishRule{id: id, program: k[0], sub: k[1], source: src})
	}

	return out, dropped
}

// publishCommand reports whether program and sub-command have a safe form and pkg/classify
// classifies "<program> <sub-command>" as one publish segment with exactly these words.
func publishCommand(table *classify.Table, program, sub string) bool {
	if !copyable(program, forms().word) || len(secrets.Detect(sub, "")) > 0 {
		return false
	}

	for _, w := range strings.Fields(sub) {
		if !forms().word.MatchString(w) {
			return false
		}
	}

	if sub != strings.Join(strings.Fields(sub), " ") {
		return false
	}

	c := classify.Classify(strings.TrimSpace(program+" "+sub), classify.Scope{}, table)

	return len(c.Segments) == 1 && c.Segments[0].Class == classify.ClassPublish &&
		c.Segments[0].Program == program && c.Segments[0].Subcommand == sub
}

func slug(s string) string {
	return strings.Trim(forms().idUnsafe.ReplaceAllString(strings.ToLower(s), "-"), "-")
}

func mapKeys[K comparable, V any](m map[K]V) func(func(K) bool) {
	return func(yield func(K) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

func registryText(servers []starterServer, unnamed, over int) string {
	var b strings.Builder

	b.WriteString("mcp:\n  unlisted: ask\n")

	if unnamed > 0 {
		fmt.Fprintf(&b, "  # left out, no safe form for the name: %d server entries\n", unnamed)
	}

	if over > 0 {
		fmt.Fprintf(&b, "  # left out, a policy holds at most %d servers: %d server names\n", maxEmitServers, over)
	}

	if len(servers) > 0 {
		b.WriteString("  servers:\n")
	}

	for _, s := range servers {
		fmt.Fprintf(&b, "    %s:\n", strconv.Quote(s.name))

		if s.unpinned {
			b.WriteString("      # unpinned: identity does not pin the code; see SCN-502\n")
		}

		for _, o := range s.others {
			fmt.Fprintf(&b, "      # also defined with identity %s\n", o)
		}

		if s.noID > 0 {
			fmt.Fprintf(&b, "      # other definitions of this name without a usable launch identity: %d\n", s.noID)
		}

		if s.identity == "" {
			b.WriteString("      # no usable launch identity: the entry matches the name only\n")
		} else {
			fmt.Fprintf(&b, "      identity: %s\n", strconv.Quote(s.identity))
		}

		b.WriteString("      default: ask\n")

		if s.autoUnnamed > 0 {
			fmt.Fprintf(&b, "      # read-only tools left at the default, no safe form for the name: %d\n", s.autoUnnamed)
		}

		if s.autoOver > 0 {
			fmt.Fprintf(&b, "      # read-only tools left at the default, an entry holds at most %d tools: %d\n",
				maxEmitTools, s.autoOver)
		}

		if len(s.auto) > 0 {
			b.WriteString("      # auto: tools annotated readOnlyHint true and destructiveHint false;" +
				" annotations are self-declared by the server and not verified.\n      tools:\n")

			for _, t := range s.auto {
				fmt.Fprintf(&b, "        %s: auto\n", strconv.Quote(t))
			}
		}
	}

	b.WriteString("\n")

	return b.String()
}

func rulesText(rules []publishRule, dropped int) string {
	var b strings.Builder

	if dropped > 0 {
		fmt.Fprintf(&b, "# %d publish tooling records were left out: not a publish command in a safe form.\n", dropped)
	}

	if len(rules) == 0 {
		return b.String()
	}

	b.WriteString("rules:\n")

	for _, r := range rules {
		fmt.Fprintf(&b, "  - id: %s\n    when: { kind: shell, program: %s", strconv.Quote(r.id), strconv.Quote(r.program))

		if r.sub != "" {
			fmt.Fprintf(&b, ", subcommand: %s", strconv.Quote(r.sub+"*"))
		}

		reason := "Publishing command found in a repository script"
		if r.source != "~" {
			reason = "Publishing command found in " + r.source
		}

		fmt.Fprintf(&b, " }\n    then: ask\n    reason: %s\n", strconv.Quote(reason))
	}

	b.WriteString("\n")

	return b.String()
}

func testsText(servers []starterServer, rules []publishRule) string {
	var t, notes strings.Builder

	for _, r := range rules {
		fmt.Fprintf(&t, "  - name: %s\n    action: { shell: %s }\n    expect: ask\n",
			strconv.Quote(r.id), strconv.Quote(strings.TrimSpace(r.program+" "+r.sub)))
	}

	for _, s := range servers {
		if strings.Contains(s.name, ".") {
			// A test names the call server.tool and is cut at the first dot, so a test of this
			// server would call another one: the output says so instead of leaving the default
			// untested in silence.
			fmt.Fprintf(&notes, "# No embedded test for the default of %s: a test action names the call"+
				" server.tool, which cannot hold a server name with a dot.\n", strconv.Quote(s.name))

			continue
		}

		tool := defaultCheckTool
		for slices.Contains(s.auto, tool) {
			tool += "-x"
		}

		fmt.Fprintf(&t, "  - name: %s\n    action: { mcp: %s", strconv.Quote("mcp-default-"+s.name), strconv.Quote(s.name+"."+tool))

		if s.identity != "" {
			fmt.Fprintf(&t, ", identity: %s", strconv.Quote(s.identity))
		}

		t.WriteString(" }\n    expect: ask\n")
	}

	if t.Len() == 0 {
		return notes.String()
	}

	return notes.String() + "tests:\n" + t.String()
}

// EmitTarget is where WriteEmitPolicy writes: Path, the root directories of the scanned
// units, and whether the user named Path as a path that may lie inside a scanned unit
// (scan-engine §9: never into a scanned unit unless the user names such a path). UnitRoots
// is required unless NamedInUnit is set.
type EmitTarget struct {
	Path        string
	UnitRoots   []string
	NamedInUnit bool
}

// WriteEmitPolicy writes the starter policy of EmitPolicy to the target atomically through
// the SafeWriter in strict mode: an output that looks like it holds a secret is not
// written. A path inside a unit root (after symbolic links) is refused unless NamedInUnit
// is set, and so is a path without unit roots to check it against or with a directory or
// root that cannot be resolved. The cleaned path is checked, and the file is written to the
// resolved directory that was checked, so neither a ".." after a symbolic link nor a link
// that is changed after the check leads elsewhere. Nothing is written on error.
func WriteEmitPolicy(ctx context.Context, to EmitTarget, in EmitPolicyInput) error {
	if to.Path == "" {
		return fmt.Errorf("%w: %w", ErrEmitPolicy, ErrEmitInUnit)
	}

	path := filepath.Clean(to.Path)

	if !to.NamedInUnit {
		dir, inside, err := insideUnit(path, to.UnitRoots)
		if err != nil || inside || len(to.UnitRoots) == 0 {
			return fmt.Errorf("%w: %w", ErrEmitPolicy, ErrEmitInUnit)
		}

		path = filepath.Join(dir, filepath.Base(path))
	}

	data, err := EmitPolicy(in)
	if err != nil {
		return err
	}

	return writeStarter(ctx, path, data)
}

// writeStarter writes data to path atomically, or nothing when it looks like it holds a secret.
func writeStarter(ctx context.Context, path string, data []byte) error {
	if _, err := (SafeWriter{StrictLate: true}).ToFile(ctx, path, Output{Format: "emit-policy", Data: data}); err != nil {
		return fmt.Errorf("%w: %w", ErrEmitPolicy, err)
	}

	return nil
}

// insideUnit reports whether the directory of path, with its symbolic links resolved, is a
// unit root or below one, or path is a unit root itself. Directories are compared as files,
// not by name, so a file system that ignores case gives no way around the check. It also
// returns the resolved directory.
func insideUnit(path string, roots []string) (dir string, inside bool, err error) {
	dir, err = filepath.Abs(filepath.Dir(path))
	if err != nil {
		return "", false, err
	}

	if dir, err = filepath.EvalSymlinks(dir); err != nil {
		return "", false, err
	}

	var above []os.FileInfo

	// The file itself usually does not exist yet; every directory above it must.
	if info, err := os.Stat(path); err == nil {
		above = append(above, info)
	}

	for d := dir; ; d = filepath.Dir(d) {
		info, err := os.Stat(d)
		if err != nil {
			return "", false, err
		}

		above = append(above, info)

		if d == filepath.Dir(d) {
			break
		}
	}

	for _, root := range roots {
		r, err := os.Stat(root)
		if err != nil {
			return "", false, err
		}

		if slices.ContainsFunc(above, func(a os.FileInfo) bool { return os.SameFile(a, r) }) {
			return dir, true, nil
		}
	}

	return dir, false, nil
}

// scriptStatements returns the segments of the statements of a script that cannot be
// classified as a whole. A statement starts at a line and takes in the next lines, at most
// maxStatementLines, until it parses. A line that starts no such statement is left out and
// the next line starts one, so a block that is broken or too long is read by the statements
// inside it. Once maxRereadBytes are read again for longer statements, every line is a
// statement of its own. Comments, empty lines and first lines longer than maxScriptLine give
// nothing.
func scriptStatements(text string, table *classify.Table) (out []classify.SegmentResult) {
	budget := maxRereadBytes

	for text != "" {
		line, rest, _ := strings.Cut(text, "\n")
		first := strings.TrimSpace(line)

		if first == "" || strings.HasPrefix(first, "#") || len(line) > maxScriptLine {
			text = rest
			continue
		}

		end, after := len(line), rest
		c := classify.Classify(text[:end], classify.Scope{}, table)

		for n := 1; n < maxStatementLines && after != "" && budget > 0; n++ {
			if c.ParseError != "syntax" && !continued(text[:end]) {
				break
			}

			next, more, _ := strings.Cut(after, "\n")
			end, after = end+1+len(next), more
			budget -= end
			c = classify.Classify(text[:end], classify.Scope{}, table)
		}

		if c.ParseError != "" {
			text = rest
			continue
		}

		out = append(out, c.Segments...)
		text = after
	}

	return out
}

// continued reports whether s ends in a backslash that is not itself escaped: a line that
// continues on the next one also parses without it.
func continued(s string) bool {
	return (len(s)-len(strings.TrimRight(s, `\`)))%2 == 1
}

// ScriptPublishTooling returns the publish_tooling records of one repository script: each
// distinct (program, sub-command) of a segment that pkg/classify classifies as publish,
// sorted. Arguments are never kept. The script is classified as a whole, so a command may
// span lines, and a here-document or a quoted string is data unless pkg/classify reads it as
// the body of a shell (a here-document with expansions is not read). A script that does not
// parse or is over the limits of pkg/classify is read statement by statement
// (scriptStatements). A script larger than 1 MiB gives nothing.
func ScriptPublishTooling(unit, source string, script []byte) []PublishTool {
	table, err := classify.Builtin()
	if err != nil || len(script) > maxScriptBytes {
		return []PublishTool{}
	}

	text := strings.ReplaceAll(string(script), "\r\n", "\n")
	whole := classify.Classify(text, classify.Scope{}, table)
	segments := whole.Segments

	if whole.ParseError != "" {
		segments = scriptStatements(text, table)
	}

	seen := map[[2]string]bool{}

	for _, s := range segments {
		if s.Class == classify.ClassPublish && s.Program != "" {
			seen[[2]string{s.Program, s.Subcommand}] = true
		}
	}

	out := []PublishTool{}

	for _, k := range slices.SortedFunc(mapKeys(seen), func(x, y [2]string) int {
		return cmp.Or(strings.Compare(x[0], y[0]), strings.Compare(x[1], y[1]))
	}) {
		out = append(out, PublishTool{Unit: unit, Program: k[0], Subcommand: k[1], Sources: []string{source}})
	}

	return out
}
