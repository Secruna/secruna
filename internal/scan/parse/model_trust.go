// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"context"
	"path"
	"path/filepath"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
)

// KindTrustEntry is the node kind of one trusted-path entry (scan-engine
// §3.4).
const KindTrustEntry = "trust_entry"

// reasonNotProbed is the Unknown reason of what only the probe determines
// when the run has no user scope (no probe), or when a repository file names
// the path: the machine's paths belong to the user scope, not to the unit.
const reasonNotProbed = "scope_not_scanned"

// reasonNotListed is the Unknown reason of a trusted path that is not listed:
// the file-system root (its top level holds automount and network mounts) or
// a path beyond maxTrustProbes. Its tree is cut at depth 0.
const reasonNotListed = "tree_truncated"

// maxTrustProbes is the number of distinct paths one call of ModelTrust
// probes at most; each probe visits up to 2,000 directory entries.
const maxTrustProbes = 64

// TrustProbe is the result of the bounded probe of one trusted path
// (scan-engine §4.9); internal/scan/discover.ProbeTrustPath produces it.
type TrustProbe struct {
	// WorkTrees is the number of directories holding a .git entry: the path
	// itself and its direct subdirectories.
	WorkTrees int
	// Self is true when the path itself holds a .git entry.
	Self bool
	// Unknown is the not_assessed reason when the count was not determined.
	Unknown string
}

// TrustEnv is what the trust producer takes from the machine.
type TrustEnv struct {
	// Home is the home directory; "" when it is not known, and then no path
	// is classified as home.
	Home string
	// Probe probes one trusted path. Nil means that no probe happens.
	Probe func(ctx context.Context, path string) TrustProbe
}

// trustSource is one entry as its file states it: the path key and the
// trust value at its location, Unknown when it is not a known one.
type trustSource struct {
	path  string
	trust model.Value
}

// ModelTrust builds one trust_entry node per Codex [projects."<path>"]
// table and per ~/.claude.json projects.<path>.hasTrustDialogAccepted
// (scan-engine §3.4), in document order: trust is trusted or untrusted
// (Codex trust_level), accepted or untrusted (Claude Code true or false),
// and Unknown for any other value. The path itself is not a field. A file
// that does not parse, or whose projects key has another shape, yields no
// node, a diagnostic and an Unparsed record naming trust_entry. Only files
// of the user unit are probed or classified: a path that a scanned
// repository states never causes a directory listing and is never root or
// home. A path is probed once per call.
func ModelTrust(ctx context.Context, u UnitInput, env TrustEnv) Produced {
	var out Produced
	user := u.Kind == "user"
	if probe := env.Probe; user && probe != nil {
		done := map[string]TrustProbe{}
		env.Probe = func(ctx context.Context, p string) TrustProbe {
			if r, ok := done[p]; ok {
				return r
			}
			if len(done) >= maxTrustProbes {
				return TrustProbe{Unknown: reasonNotListed}
			}
			done[p] = probe(ctx, p)
			return done[p]
		}
	}
	for _, f := range u.Files {
		var (
			entries []trustSource
			diags   []Diagnostic
			ok      bool
		)
		claude := f.Client == ClientClaudeCode && path.Base(f.Path) == ".claude.json"
		switch {
		case claude:
			entries, diags, ok = claudeTrust(ctx, u, f)
		case f.Client == "codex" && f.Format == "toml" && path.Base(f.Path) != "requirements.toml":
			entries, diags, ok = codexTrust(ctx, u, f)
		default:
			continue
		}
		out.Diagnostics = append(out.Diagnostics, diags...)
		if !ok {
			out.Unparsed = append(out.Unparsed, Unparsed{Unit: u.ID, Path: f.Path, Kinds: []string{KindTrustEntry}})
			continue
		}
		for _, e := range entries {
			n := commonNode(u, f, KindTrustEntry)
			n.PrivacyRestricted = n.PrivacyRestricted || claude
			n.Fields = trustFields(ctx, e, env, user)
			out.Nodes = append(out.Nodes, n)
		}
	}
	return out
}

func shapeDiagnostic(u UnitInput, f FileInput, line, column int, msg string) Diagnostic {
	return NewDiagnostic(CodeParseError, Location{Unit: u.ID, Path: f.Path, Line: line, Column: column}, msg)
}

// codexTrust reads projects.<path>.trust_level of a Codex TOML file.
func codexTrust(ctx context.Context, u UnitInput, f FileInput) ([]trustSource, []Diagnostic, bool) {
	t, diags := TOML(ctx, Input{Unit: u.ID, Path: f.Path, Data: f.Data})
	if t == nil {
		return nil, diags, false
	}
	projects := t.Root.member("projects")
	if projects == nil {
		return nil, diags, true
	}
	if projects.Kind != TOMLTable {
		at := projects.Span.Start
		return nil, append(diags, shapeDiagnostic(u, f, at.Line, at.Column, "projects is not a table")), false
	}
	var out []trustSource
	for _, m := range projects.Members {
		at := m.Value
		known := false
		if m.Value.Kind == TOMLTable {
			if level := m.Value.member("trust_level"); level != nil {
				at = level
				known = level.Kind == TOMLString && (level.Text == "trusted" || level.Text == "untrusted")
			}
		}
		l := model.Loc{Line: at.Span.Start.Line, Col: at.Span.Start.Column}
		trust := model.NewUnknown(reasonUnparsed, l)
		if known {
			trust = model.NewString(at.Text, "", l)
		}
		out = append(out, trustSource{path: m.Name, trust: trust})
	}
	return out, diags, true
}

// claudeTrust reads projects.<path>.hasTrustDialogAccepted of ~/.claude.json
// with the privacy reader of §2.9. An entry without the key states no trust
// decision and gives no node.
func claudeTrust(ctx context.Context, u UnitInput, f FileInput) ([]trustSource, []Diagnostic, bool) {
	r, diags := ClaudeJSON(ctx, Input{Unit: u.ID, Path: f.Path, Data: f.Data})
	if r == nil || r.Tree == nil {
		return nil, diags, false
	}
	projects := r.Tree.Root
	if projects.Kind == KindObject {
		if projects = projects.Get("projects"); projects == nil {
			return nil, diags, true
		}
	}
	if projects.Kind != KindObject {
		return nil, append(diags, shapeDiagnostic(u, f, projects.Start.Line, projects.Start.Column, "projects is not an object")), false
	}
	var out []trustSource
	for _, m := range projects.Members {
		accepted := m.Value.Get("hasTrustDialogAccepted")
		if accepted == nil || projects.Get(m.Name) != m.Value {
			continue // no decision, or a repeated path: the last member is the one used
		}
		l := loc(accepted)
		trust := model.NewUnknown(reasonUnparsed, l)
		switch {
		case accepted.Kind == KindBool && accepted.Bool:
			trust = model.NewString("accepted", "", l)
		case accepted.Kind == KindBool:
			trust = model.NewString("untrusted", "", l)
		}
		out = append(out, trustSource{path: m.Name, trust: trust})
	}
	return out, diags, true
}

// trustPath returns the cleaned path key of a trust entry and whether it is
// absolute. A key absolute in the form of the host is cleaned in that form; a
// key that starts with a slash is a POSIX path on every host, so that the
// same file states the same entries on Windows (it keeps its slashes).
func trustPath(p string) (string, bool) {
	switch {
	case filepath.IsAbs(p):
		return filepath.Clean(p), true
	case strings.HasPrefix(p, "/"):
		return path.Clean(p), true
	}
	return "", false
}

// trustFields returns the fields of one entry. path_kind is root or home by
// the path alone (user unit only); otherwise the probe decides:
// multi_repo_parent when it counts more than one work tree, single_repo when
// only the path itself is a work tree, else other.
// Only a trusted or accepted absolute path other than the root is probed.
// Whatever the probe would have determined and did not is Unknown, never
// other or 0: input_unparsed when the trust value or the path did not parse,
// and the probe's reason otherwise. An untrusted path needs no probe, so its
// probe fields are null.
func trustFields(ctx context.Context, e trustSource, env TrustEnv, user bool) []model.Member {
	l := e.trust.Loc()
	text := func(s string) model.Value { return model.NewString(s, "", l) }
	fields := func(kind, found model.Value) []model.Member {
		return []model.Member{
			{Key: "trust", Value: e.trust},
			{Key: "path_kind", Value: kind},
			{Key: "work_trees_found", Value: found},
		}
	}
	clean, ok := trustPath(e.path)
	if !ok {
		return fields(model.NewUnknown(reasonUnparsed, l), model.NewUnknown(reasonUnparsed, l))
	}
	if !user {
		return fields(model.NewUnknown(reasonNotProbed, l), model.NewUnknown(reasonNotProbed, l))
	}
	kind, found := model.NewUnknown(reasonNotProbed, l), model.NewUnknown(reasonNotProbed, l)
	byPath, root := true, false
	switch {
	case clean == "/" || clean == filepath.VolumeName(clean)+string(filepath.Separator):
		kind, root = text("root"), true
	case env.Home != "" && filepath.Clean(clean) == filepath.Clean(env.Home):
		kind = text("home")
	default:
		byPath = false
	}
	s, _ := e.trust.Str()
	switch {
	case e.trust.IsUnknown():
		unparsed := model.NewUnknown(reasonUnparsed, l)
		if !byPath {
			kind = unparsed
		}
		return fields(kind, unparsed)
	case s != "trusted" && s != "accepted":
		if !byPath {
			kind = model.NewNull(l)
		}
		return fields(kind, model.NewNull(l))
	case env.Probe == nil:
		return fields(kind, found)
	case root:
		return fields(kind, model.NewUnknown(reasonNotListed, l))
	}
	r := env.Probe(ctx, clean)
	switch {
	case r.Unknown != "":
		found = model.NewUnknown(r.Unknown, l)
		if !byPath {
			kind = found
		}
		return fields(kind, found)
	case byPath:
	case r.WorkTrees > 1:
		kind = text("multi_repo_parent")
	case r.Self:
		kind = text("single_repo")
	default:
		kind = text("other")
	}
	return fields(kind, model.NewInt(int64(r.WorkTrees), l))
}
