// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cigitlab

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"path"
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
)

// Client is the client and platform name of GitLab CI nodes.
const Client = "gitlab-ci"

// The limits of include resolution and of expansion.
const (
	// MaxIncludeDepth is the deepest chain of nested local includes.
	MaxIncludeDepth = 5
	// MaxIncludeFiles is the number of local files read for one pipeline.
	MaxIncludeFiles = 150
	// maxExtendsDepth is the deepest chain of extends.
	maxExtendsDepth = 11
	// maxWork bounds the map members and values visited while includes,
	// extends and job fields are expanded, so that a small file cannot ask
	// for a quadratic expansion.
	maxWork = 1_000_000
	// referenceWork is the work of one include or trigger reference, which
	// takes far more memory than a map member.
	referenceWork = 100
	// maxIncludeBytes bounds the bytes read from local includes of one
	// pipeline; no further include is read beyond it.
	maxIncludeBytes = 2 * parse.MaxFileBytes
)

// The limits of include resolution that parse_limit_exceeded names.
const (
	// limitIncludeDepth is MaxIncludeDepth.
	limitIncludeDepth parse.Limit = "include_depth"
	// limitIncludes is the budget of files, bytes and nodes of the includes.
	limitIncludes parse.Limit = "includes"
)

// Input is one .gitlab-ci.yml and the reader of its unit.
type Input struct {
	// Unit is the unit id; Path the unit-relative path of the file.
	Unit, Path string
	// Data is the content of the file.
	Data []byte
	// MaxFileBytes is the configured size limit; zero means the default.
	MaxFileBytes int64
	// ReadFile returns at most limit bytes of a unit-relative file (forward
	// slashes, no leading slash). It must refuse a path that leaves the
	// unit. Nil leaves every local include unresolved.
	ReadFile func(ctx context.Context, path string, limit int64) ([]byte, error)
}

// loader reads one pipeline: the entry file and its local includes.
type loader struct {
	ctx   context.Context //nolint:containedctx // one parse, as the YAML builder of the parent package
	in    Input
	diags []parse.Diagnostic
	// includes are the include references in resolution order; complete is
	// false once one of them is unresolved.
	includes []model.Value
	complete bool
	// fileOf names the file of the top-level values and of their members.
	fileOf map[*parse.YAMLValue]string
	// values and names hold the model value of every scalar and name already
	// converted, so that a value inherited by many jobs is checked for a
	// credential once.
	values map[*parse.YAMLValue]model.Value
	names  map[string]model.Value
	// files, bytes, nodes and work count against the limits.
	files, bytes, nodes, work int
	// failed is the limit or error that ends the parse without nodes.
	failed *parse.Diagnostic
	// limited holds the include limits already reported.
	limited map[parse.Limit]bool
}

func newLoader(ctx context.Context, in Input) *loader {
	return &loader{
		ctx: ctx, in: in, complete: true, fileOf: map[*parse.YAMLValue]string{},
		values: map[*parse.YAMLValue]model.Value{}, names: map[string]model.Value{},
		limited: map[parse.Limit]bool{},
	}
}

// Parse builds the CI nodes of one pipeline file: a ci_pipeline node, then
// each job followed by its steps. A file that does not parse, or that
// exceeds a limit, yields diagnostics, no node and an Unparsed record.
func Parse(ctx context.Context, in Input) parse.Produced {
	l := newLoader(ctx, in)
	var nodes []model.Node
	root, ok := l.load(in.Path, in.Data, []string{in.Path})
	if ok && l.failed == nil {
		nodes = l.build(root)
	}
	if l.failed != nil {
		l.diags = append(l.diags, *l.failed)
	}
	if !ok || l.failed != nil {
		kinds := []string{model.KindCIPipeline, model.KindCIJob, model.KindCIStep}
		return parse.Produced{Diagnostics: l.diags, Unparsed: []parse.Unparsed{{Unit: in.Unit, Path: in.Path, Kinds: kinds}}}
	}
	return parse.Produced{Nodes: nodes, Diagnostics: l.diags}
}

func (l *loader) diag(code parse.Code, file string, pos parse.YAMLPos, msg string) parse.Diagnostic {
	return parse.NewDiagnostic(code, parse.Location{Unit: l.in.Unit, Path: file, Line: pos.Line, Column: pos.Column}, msg)
}

// fail ends the parse of the pipeline; the first failure is kept.
func (l *loader) fail(d parse.Diagnostic) {
	if l.failed == nil {
		l.failed = &d
	}
}

// spend counts n units of expansion work and reports whether the budget
// holds; beyond it the pipeline is not modelled.
func (l *loader) spend(n int) bool {
	if l.failed != nil {
		return false
	}
	if l.work += n; l.work > maxWork {
		d := l.diag(parse.CodeParseLimitExceeded, l.in.Path, parse.YAMLPos{}, "limit: "+string(parse.LimitYAMLNodes))
		d.Limit = parse.LimitYAMLNodes
		l.fail(d)
	}
	return l.failed == nil
}

// load parses one file, resolves its includes and returns its top-level
// mapping merged over the included ones. stack holds the files being
// loaded, the entry file first.
func (l *loader) load(file string, data []byte, stack []string) (*parse.YAMLValue, bool) {
	root, ok := l.document(file, data)
	if !ok {
		return nil, false
	}
	if root == nil || root.Kind == parse.YAMLNull {
		root = &parse.YAMLValue{Kind: parse.YAMLMap}
	}
	if root.Kind != parse.YAMLMap {
		l.diags = append(l.diags, l.diag(parse.CodeParseError, file, root.Pos, "top level is not a mapping"))
		return nil, false
	}
	if l.nodes += count(root); l.nodes > parse.MaxYAMLNodes {
		d := l.diag(parse.CodeParseLimitExceeded, file, parse.YAMLPos{}, "limit: "+string(parse.LimitYAMLNodes))
		d.Limit = parse.LimitYAMLNodes
		l.diags = append(l.diags, d)
		return nil, false
	}
	l.fileOf[root] = file
	for _, m := range root.Members {
		l.fileOf[m.Value] = file
		for _, mm := range m.Value.Members {
			l.fileOf[mm.Value] = file
			if mm.Name == "hooks" {
				for _, h := range mm.Value.Members {
					l.fileOf[h.Value] = file
				}
			}
		}
	}
	var acc *parse.YAMLValue
	entries := []*parse.YAMLValue{}
	if inc := member(root, "include"); inc != nil && inc.Kind == parse.YAMLSeq {
		entries = inc.Elems
	} else if inc != nil {
		entries = append(entries, inc)
	}
	for _, e := range entries {
		sub, ok := l.include(e, file, stack)
		if !ok {
			l.diags = append(l.diags, l.diag(parse.CodeParseError, file, e.Pos, "include entry is not a path or a known include kind"))
			return nil, false
		}
		acc = l.merge(acc, sub)
	}
	return l.merge(acc, root), true
}

// document parses one file and returns its top-level value. A file of two
// documents whose first holds only spec: is a header and its content; the
// content is the second document. Any other file of more than one document is
// refused: its further documents would be dropped while the model is complete.
func (l *loader) document(file string, data []byte) (*parse.YAMLValue, bool) {
	in := parse.Input{Unit: l.in.Unit, Path: file, Data: data, MaxFileBytes: l.in.MaxFileBytes}
	doc, diags := parse.YAML(l.ctx, in)
	if i := slices.IndexFunc(diags, isMultiDocument); doc != nil && i >= 0 {
		pos := parse.YAMLPos{Line: diags[i].Line}
		diags = slices.DeleteFunc(diags, isMultiDocument)
		h := doc.Root
		content, found := afterHeader(data, h)
		if !found {
			l.diags = append(l.diags, diags...)
			l.diags = append(l.diags, l.diag(parse.CodeParseError, file, pos, "more than one YAML document and the first is not a spec: header"))
			return nil, false
		}
		in.Data = content
		doc, diags = parse.YAML(l.ctx, in)
		if i := slices.IndexFunc(diags, isMultiDocument); doc != nil && i >= 0 {
			pos = parse.YAMLPos{Line: diags[i].Line}
			l.diags = append(l.diags, slices.DeleteFunc(diags, isMultiDocument)...)
			l.diags = append(l.diags, l.diag(parse.CodeParseError, file, pos, "more than one YAML document after the spec: header"))
			return nil, false
		}
	}
	l.diags = append(l.diags, diags...)
	if doc == nil {
		// A file that ran into a limit has used the budget of the pipeline:
		// no further include is read, so that includes cannot multiply it.
		if slices.ContainsFunc(diags, func(d parse.Diagnostic) bool {
			return d.Code == parse.CodeParseLimitExceeded || d.Code == parse.CodeParseTimeout
		}) {
			l.nodes = parse.MaxYAMLNodes
		}
		return nil, false
	}
	return doc.Root, true
}

func isMultiDocument(d parse.Diagnostic) bool { return d.Code == parse.CodeYAMLMultiDocument }

// afterHeader returns the document that follows the spec: header h of data,
// with the lines before it blanked so that positions stay those of the file.
// found is false when h is not a mapping of spec: alone. A document marker
// at the start of a line cannot occur inside a value, so the first one after
// the header's line ends the header.
func afterHeader(data []byte, h *parse.YAMLValue) ([]byte, bool) {
	if h == nil || h.Kind != parse.YAMLMap || len(h.Members) != 1 || h.Members[0].Name != "spec" {
		return nil, false
	}
	for line, off := 1, 0; off < len(data); line++ {
		next := len(data)
		if end := bytes.IndexByte(data[off:], '\n'); end >= 0 {
			next = off + end + 1
		}
		if line > h.Pos.Line {
			switch s := data[off:next]; {
			case marker(s, "---"):
				return append(bytes.Repeat([]byte("\n"), line-1), data[off:]...), true
			case marker(s, "..."):
				return append(bytes.Repeat([]byte("\n"), line), data[next:]...), true
			}
		}
		off = next
	}
	return nil, false
}

// marker reports whether line starts with the document marker m.
func marker(line []byte, m string) bool {
	rest, ok := bytes.CutPrefix(line, []byte(m))
	return ok && (len(rest) == 0 || strings.ContainsRune(" \t\r\n", rune(rest[0])))
}

func count(v *parse.YAMLValue) int {
	n := 1
	for _, m := range v.Members {
		n += count(m.Value)
	}
	for _, e := range v.Elems {
		n += count(e)
	}
	return n
}

// include records one include entry of file and, for a local file inside
// the unit, returns its loaded mapping. ok is false for an entry of no
// known form.
func (l *loader) include(e *parse.YAMLValue, file string, stack []string) (*parse.YAMLValue, bool) {
	if isConditional(e) {
		l.complete = false
	}
	if v := localTarget(e); v != nil {
		return l.local(v, origin(e, file), file, stack), true
	}
	refs, ok := l.external(e, file)
	if ok {
		l.includes = append(l.includes, refs...)
		l.complete = false
	}
	return nil, ok
}

// isConditional reports whether an include entry has rules:. They are not
// evaluated, so it is not known whether the pipeline has the included file.
func isConditional(e *parse.YAMLValue) bool {
	v := member(e, "rules")
	return v != nil && v.Kind != parse.YAMLNull
}

// origin returns the members that every reference of the include entry e of
// file has.
func origin(e *parse.YAMLValue, file string) []model.Member {
	out := []model.Member{{Key: "file", Value: str(file)}}
	if isConditional(e) {
		out = append(out, model.Member{Key: "conditional", Value: model.NewBool(true, loc(e))})
	}
	return out
}

// localTarget returns the path of an include entry of kind local, or nil.
func localTarget(e *parse.YAMLValue) *parse.YAMLValue {
	if e.Kind == parse.YAMLString && !strings.HasPrefix(e.Text, "http://") && !strings.HasPrefix(e.Text, "https://") {
		return e
	}
	return member(e, "local")
}

// external returns the references of an include entry of file that is not
// local: one, or one per file of a project. ok is false for an entry of no
// known form. The pin class is read from the form of the reference: a ref
// that looks like a version may be a branch.
func (l *loader) external(e *parse.YAMLValue, file string) (refs []model.Value, ok bool) {
	ref := func(kind string, target *parse.YAMLValue, pin string, extra ...model.Member) {
		if !l.spend(referenceWork) {
			return
		}
		extra = append(origin(e, file), extra...)
		refs = append(refs, reference(kind, l.scalar(target, ""), pin, false, "external", extra...))
	}
	if e.Kind == parse.YAMLString {
		ref("remote", e, model.CIPinNone)
		return refs, true
	}
	if v := member(e, "project"); v != nil {
		at := member(e, "ref")
		pin := model.CIPinNone
		switch {
		case at == nil:
		case strings.Contains(at.Text, "$"):
			pin = ""
		case isHex(at.Text, 40) || isHex(at.Text, 64):
			pin = model.CIPinCommit
		case versionParts(at.Text) == 3:
			pin = model.CIPinExactVersion
		}
		files := []*parse.YAMLValue{member(e, "file")}
		if files[0] != nil && files[0].Kind == parse.YAMLSeq {
			files = files[0].Elems
		}
		for _, f := range files {
			ref("project", f, pin, model.Member{Key: "project", Value: l.scalar(v, "")}, model.Member{Key: "ref", Value: l.scalar(at, "")})
		}
		return refs, true
	}
	if v := member(e, "remote"); v != nil {
		pin := model.CIPinNone
		if in := member(e, "integrity"); in != nil && strings.HasPrefix(in.Text, "sha256-") {
			pin = model.CIPinDigest
		}
		ref("remote", v, pin)
		return refs, true
	}
	if v := member(e, "template"); v != nil {
		ref("template", v, model.CIPinNone)
		return refs, true
	}
	if v := member(e, "component"); v != nil {
		version, found := afterLast(v.Text, "@")
		pin := model.CIPinNone
		switch parts := versionParts(version); {
		case !found:
		case strings.Contains(version, "$"):
			pin = ""
		case isHex(version, 40) || isHex(version, 64):
			pin = model.CIPinCommit
		case parts == 3 || isPreRelease(version):
			pin = model.CIPinExactVersion
		case parts > 0 || version == "~latest":
			pin = model.CIPinRange
		}
		ref("component", v, pin, model.Member{Key: "ref", Value: model.NewString(version, "", loc(v))})
		return refs, true
	}
	return nil, false
}

// localPath returns the unit-relative path of a local include, or the
// reason it is not resolved. A path is relative to the unit root with or
// without a leading slash; one that leaves the root is never opened.
func localPath(target string) (string, string) {
	switch {
	case strings.Contains(target, "$"):
		return "", "variable"
	case strings.Contains(target, "*"):
		return "", "wildcard"
	}
	p := path.Clean(strings.TrimPrefix(target, "/"))
	switch {
	case p == "." || !fs.ValidPath(p):
		return "", "outside_unit"
	case strings.ContainsAny(p, "\\:\x00"):
		// A file name on Linux; a drive, a stream or a folder on Windows.
		return "", "unsupported_path"
	}
	return p, ""
}

// limit reports an include limit at the include of file that it refuses;
// each limit is reported once per pipeline.
func (l *loader) limit(lim parse.Limit, file string, pos parse.YAMLPos) {
	if l.limited[lim] {
		return
	}
	l.limited[lim] = true
	d := l.diag(parse.CodeParseLimitExceeded, file, pos, "limit: "+string(lim))
	d.Limit = lim
	l.diags = append(l.diags, d)
}

// local resolves one include of kind local. Whatever is not read (a cycle,
// a chain deeper than MaxIncludeDepth, a path outside the unit, an absent
// or unparsable file) is recorded as unresolved and leaves the pipeline
// incomplete. from are the members of its reference.
func (l *loader) local(target *parse.YAMLValue, from []model.Member, file string, stack []string) *parse.YAMLValue {
	unresolved := func(reason string) *parse.YAMLValue {
		l.includes = append(l.includes, reference("local", l.scalar(target, ""), "", false, reason, from...))
		l.complete = false
		return nil
	}
	p, reason := localPath(target.Text)
	switch {
	case target.Kind != parse.YAMLString:
		reason = "invalid"
	case reason != "":
	case slices.Contains(stack, p):
		reason = "cycle"
	case len(stack) > MaxIncludeDepth:
		reason = "depth"
	case l.in.ReadFile == nil:
		reason = "no_reader"
	case l.files >= MaxIncludeFiles || l.bytes >= maxIncludeBytes || l.nodes >= parse.MaxYAMLNodes:
		reason = "limit"
	}
	switch reason {
	case "depth":
		l.limit(limitIncludeDepth, file, target.Pos)
	case "limit":
		l.limit(limitIncludes, file, target.Pos)
	}
	if reason != "" {
		return unresolved(reason)
	}
	l.files++
	limit := int64(parse.MaxFileBytes)
	if l.in.MaxFileBytes > 0 && l.in.MaxFileBytes < limit {
		limit = l.in.MaxFileBytes
	}
	// One byte more than the limit, so that a larger file is refused as too large.
	data, err := l.in.ReadFile(l.ctx, p, limit+1)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return unresolved("not_found")
	case errors.Is(err, fs.ErrPermission):
		l.diags = append(l.diags, l.diag(parse.CodePermissionDenied, p, parse.YAMLPos{}, "a local include could not be opened"))
		return unresolved("unreadable")
	case err != nil:
		return unresolved("unreadable")
	}
	l.bytes += len(data)
	at := len(l.includes)
	l.includes = append(l.includes, reference("local", l.scalar(target, ""), model.CIPinCommit, true, "", from...))
	sub, ok := l.load(p, data, append(slices.Clip(stack), p))
	if !ok {
		l.includes[at] = reference("local", l.scalar(target, ""), "", false, "parse_failed", from...)
		l.complete = false
	}
	return sub
}
