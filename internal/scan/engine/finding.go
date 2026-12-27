// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/secrets"
)

// Errors of Build. None of them carries any part of a scanned file.
var (
	// ErrUnsupported: the rule or the origin uses a feature that this stage
	// does not build yet (aggregates, capture locations, TOML
	// keys, other evidence sources and functions).
	ErrUnsupported = errors.New("engine: finding construction does not support this yet")
	// ErrLocation: the hit has no unit, no usable path, or a pointer that does
	// not lie in its node.
	ErrLocation = errors.New("engine: hit has no usable unit, path or pointer")
	// ErrTemplate: a message or discriminator names something that is not an
	// evidence field, or a discriminator uses a secret summary.
	ErrTemplate = errors.New("engine: template does not match the evidence fields")
	// ErrEvidence: an evidence field cannot be computed from its source.
	ErrEvidence = errors.New("engine: evidence field cannot be computed")
)

// The values of Location.KeyFormat and Origin.KeyFormat.
const (
	KeyJSONPointer = "json_pointer"
	KeyTOML        = "toml_key"
	KeyLine        = "line"
)

// Limits of scan-engine §5.1 and §5.4, in characters.
const (
	maxMessage      = 600
	maxMessageValue = 120
	maxEvidence     = 512
	// autoApproveKey is the VS Code settings key of the auto_approve entries.
	autoApproveKey = "chat.tools.terminal.autoApprove"
	// maxEvidenceItems bounds the items of a list and the members of a map in
	// an evidence field; the first ones in document order are kept.
	maxEvidenceItems = 100
)

// Location is where a finding is (scan-engine §5.1, §5.3). Lines and
// columns are 1-based and absent when the value has no source location.
type Location struct {
	Path        string `json:"path"`
	StartLine   int    `json:"start_line,omitempty"`
	EndLine     int    `json:"end_line,omitempty"`
	StartColumn int    `json:"start_column,omitempty"`
	EndColumn   int    `json:"end_column,omitempty"`
	Key         string `json:"key,omitempty"`
	KeyFormat   string `json:"key_format,omitempty"`
}

// Finding is one finding record of secruna.scan/v1 (scan-engine §5.1,
// FR-1.6), with the fields that stage 5 fills from a hit. Severity and
// confidence are the defaults of the rule.
type Finding struct {
	RelatedLocations []Location `json:"related_locations,omitempty"`
	ID               string     `json:"id"`
	RuleID           string     `json:"rule_id"`
	RuleVersion      int        `json:"rule_version"`
	Severity         string     `json:"severity"`
	Confidence       string     `json:"confidence"`
	Title            string     `json:"title"`
	Message          string     `json:"message"`
	Target           string     `json:"target"`
	ASI              []string   `json:"asi"`
	Unit             string     `json:"unit"`
	Client           string     `json:"client,omitempty"`
	Location         Location   `json:"location"`
	Scope            string     `json:"scope"`
	// GitTracked is nil when the git state of the file is not known.
	GitTracked *bool `json:"git_tracked"`
	// Evidence holds the evidence fields of the rule: strings (redacted),
	// booleans, integers, nil, lists, maps and secrets.Summary. It never
	// holds a secret (FR-1.8).
	Evidence        map[string]any `json:"evidence"`
	Remediation     string         `json:"remediation"`
	References      []string       `json:"references"`
	Fingerprint     string         `json:"fingerprint"`
	commandSource   commandSource
	commandPatterns []any
	// runsScript is the tracked script that the originating command runs;
	// followedScript is the script whose line an SCN-701 finding reports.
	runsScript, followedScript string
}

// Origin is what the model builder knows about the source of a subject node
// and the node does not carry.
type Origin struct {
	// Base is the pointer of the node in its file (mcpServers, linear). The
	// fields of the node below it mirror the file.
	Base []Segment
	// KeyFormat is KeyJSONPointer (also when empty) or KeyLine for a
	// line-based file.
	KeyFormat string
	// Loc is the source location of the node, used when the value has none.
	Loc model.Loc
	// Line is the source line of a line-based file. It is hashed after its
	// secrets are replaced and is never stored.
	Line string
	// Home is the home directory when the file is ~/.claude.json, whose
	// project keys are absolute paths; otherwise "". Without it such a key
	// stays absolute in the anchor and in location.key.
	Home string
	// Source is the content of the file. It is read only to turn the byte
	// span of Loc into the end line and column, and is never stored or
	// hashed. Without it the end stays absent.
	Source []byte
}

// Raw is a raw hit: a hit of the rule evaluation with the origin of its node,
// the let bindings of its value context (rules.PlanHit.Lets), which an
// evidence field reads with from let:<name>, and the name of the branch that
// matched (rules.PlanHit.Branch, "" for a single selector), which an evidence
// field reads with from branch.
type Raw struct {
	Hit    rules.Hit
	Origin Origin
	Lets   map[string]rules.Tri
	// Branch is the matching branch name from rules.PlanHit (empty for a selector).
	Branch string
	// Scan contains the same run and unit facts used during rule evaluation.
	Scan model.Value
	// Commands are the unit command nodes used to attach collecting-source evidence.
	Commands []model.Node
	// Others are the other hits of the group of an aggregate: unit rule, in
	// group order; their files are the related locations of the finding.
	Others []rules.Hit
}

// Build turns the hits of rule r in one unit, in document order, into
// findings in the same order (scan-engine §5.1, §5.5). Findings with the
// same identity are numbered in that order; a number that would give the
// identity of another finding is skipped. Build fails closed: when one hit
// cannot be turned into a complete finding it returns an error and no finding
// at all, and the caller reports the rule as not assessed for the unit.
func Build(r *rules.Rule, raws []Raw) ([]Finding, error) {
	fs, _, err := build(r, raws)
	return fs, err
}

// build is Build; it also returns the canonical object of each fingerprint.
func build(r *rules.Rule, raws []Raw) ([]Finding, [][]byte, error) {
	if r == nil {
		return nil, nil, fmt.Errorf("%w: no rule", ErrUnsupported)
	}
	fs := make([]Finding, 0, len(raws))
	ids := make([]identity, 0, len(raws))
	canonicals := make([][]byte, 0, len(raws))
	// own holds the canonical object of every hit before duplicates are
	// numbered, by unit. A number never yields one of them: a rendered
	// discriminator may itself end in #n, and its finding keeps it.
	own := map[string]bool{}
	for _, raw := range raws {
		f, id, err := draft(r, raw)
		if err != nil {
			return nil, nil, fmt.Errorf("engine: rule %s: %w", r.ID, err)
		}
		c, err := id.canonical(0)
		if err != nil {
			return nil, nil, fmt.Errorf("engine: rule %s: %w", r.ID, err)
		}
		own[f.Unit+"\n"+string(c)] = true
		fs, ids, canonicals = append(fs, f), append(ids, id), append(canonicals, c)
	}
	last := map[string]int{} // the last number given to an identity
	for i := range fs {
		unit := fs[i].Unit + "\n"
		key := unit + string(canonicals[i])
		n, duplicate := last[key]
		for taken := duplicate; taken; {
			n++
			c, err := ids[i].canonical(n)
			if err != nil {
				return nil, nil, fmt.Errorf("engine: rule %s: %w", r.ID, err)
			}
			canonicals[i], taken = c, own[unit+string(c)]
		}
		last[key] = n
		fs[i].Fingerprint = fingerprintOf(canonicals[i])
		fs[i].ID = findingID(fs[i].Unit, fs[i].Fingerprint)
	}
	return fs, canonicals, nil
}

// draft builds the finding of one hit without fingerprint and id, and the
// identity from which they are computed.
func draft(r *rules.Rule, raw Raw) (Finding, identity, error) {
	n := raw.Hit.Node
	unit := r.Report.Aggregate == "unit"
	if a := r.Report.Aggregate; a != "" && a != "none" && !unit {
		return Finding{}, identity{}, fmt.Errorf("%w: report.aggregate", ErrUnsupported)
	}
	if n.Unit == "" {
		return Finding{}, identity{}, fmt.Errorf("%w: no unit", ErrLocation)
	}
	var (
		loc, anchor = Location{}, anchorUnit
		related     []Location
		err         error
	)
	if unit {
		loc, related, err = unitLocations(raw)
	} else {
		loc, anchor, err = locate(r.Report.Location, raw)
	}
	if err != nil {
		return Finding{}, identity{}, err
	}
	ev, err := evidence(r.Report.Evidence, raw)
	if err != nil {
		return Finding{}, identity{}, err
	}
	msg, err := expand(r.Report.Message, ev, maxMessageValue, true)
	if err != nil {
		return Finding{}, identity{}, err
	}
	id := identity{RuleID: r.ID, Path: loc.Path, Anchor: anchor}
	if unit {
		id.Path = "." // scan-engine §5.5: '.' for unit-level findings
	}
	if fp := r.Report.Fingerprint; fp != nil && fp.Discriminator != nil {
		if id.Discriminator, err = expand(*fp.Discriminator, ev, 0, false); err != nil {
			return Finding{}, identity{}, err
		}
	}
	f := Finding{
		RuleID: r.ID, RuleVersion: r.Version, Severity: r.Severity.Default, Confidence: r.Confidence,
		Title: r.Title, Message: cutMessage(redactMessage(msg), maxMessage), Target: r.Target, ASI: append([]string{}, r.ASI...),
		Unit: n.Unit, Client: n.Client, Location: loc, Scope: string(n.Scope),
		Evidence: ev, Remediation: r.Remediation, References: []string{}, RelatedLocations: related,
	}
	if d := raw.Hit.Detector; d != nil {
		for _, related := range d.Related {
			loc, _, err := detectorLocation(related, raw.Origin.Home)
			if err != nil {
				return Finding{}, identity{}, err
			}
			f.RelatedLocations = append(f.RelatedLocations, loc)
		}
		if d.Confidence != "" && slices.Index(confidences(), d.Confidence) >= 0 && slices.Index(confidences(), d.Confidence) < slices.Index(confidences(), f.Confidence) {
			f.Confidence = d.Confidence
		}
	}
	commandProvenance(&f, raw)
	if b, ok := n.GitTracked.Bool(); ok {
		f.GitTracked = &b
	}
	for _, ref := range r.References {
		f.References = append(f.References, ref.URL)
	}
	return f, id, nil
}

// locate returns the location of the hit and the anchor of its fingerprint,
// in the order of preference of scan-engine §5.5: the key when the
// location has one, the normalised line of a line-based file, else file:.
func locate(mode string, raw Raw) (Location, string, error) {
	if mode == "detector" && raw.Hit.Detector != nil {
		return detectorLocation(raw.Hit.Detector.Location, raw.Origin.Home)
	}
	path, err := locationPath(raw.Hit.Node.File, raw.Hit.Node.Scope)
	if err != nil {
		return Location{}, "", err
	}
	if len(raw.Origin.Base) == 0 && raw.Origin.KeyFormat != KeyLine && strings.HasPrefix(sourceString(raw.Hit.Node.Root(), "key"), "/") {
		// The node states its place in the file and the origin does not: the
		// key would be relative to the node.
		return Location{}, "", fmt.Errorf("%w: no base", ErrLocation)
	}
	segs, span := slices.Clone(raw.Origin.Base), raw.Origin.Loc
	switch mode {
	case "", "value":
		rel, err := segments(raw.Hit.Node.Root(), raw.Hit.Pointer)
		if err != nil {
			return Location{}, "", err
		}
		if sourceString(raw.Hit.Node.Root(), "list") == "auto_approve" {
			// The entry is a member name of the map; its text stays out of
			// location.key, as evidence that is not uploaded.
			rel = []Segment{{Name: autoApproveKey}}
		}
		segs = append(segs, rel...)
		if l := raw.Hit.Value.Loc(); l != (model.Loc{}) {
			span = l
		}
	case "detector":
		if raw.Hit.Detector == nil {
			return Location{}, "", ErrUnsupported
		}
		d := raw.Hit.Detector.Location
		path, err = locationPath(d.Path, raw.Hit.Node.Scope)
		if err != nil {
			return Location{}, "", err
		}
		span, segs = model.Loc{Line: d.Line}, nil
		if d.Pointer != "" {
			if !strings.HasPrefix(d.Pointer, "/") {
				return Location{}, "", ErrLocation
			}
			for _, tok := range strings.Split(d.Pointer[1:], "/") {
				segs = append(segs, Segment{Name: strings.NewReplacer("~1", "/", "~0", "~").Replace(tok)})
			}
		}
	case "subject":
	default:
		return Location{}, "", fmt.Errorf("%w: report.location", ErrUnsupported)
	}
	loc := Location{Path: path, StartLine: span.Line, StartColumn: span.Col}
	loc.EndLine, loc.EndColumn = end(span, raw.Origin.Source)
	switch raw.Origin.KeyFormat {
	case KeyLine:
		loc.KeyFormat = KeyLine
		var spans [][2]int
		for _, m := range secrets.Detect(raw.Origin.Line, "") {
			spans = append(spans, [2]int{m.Start, m.End})
		}
		anchor, err := lineAnchor(raw.Origin.Line, spans)
		return loc, anchor, err
	case "", KeyJSONPointer:
	default:
		return Location{}, "", fmt.Errorf("%w: key format", ErrUnsupported)
	}
	if len(segs) == 0 {
		return loc, anchorFile, nil
	}
	anchor, err := keyAnchor(segs, raw.Origin.Home)
	for _, s := range fileSegments(raw.Hit.Node, segs) {
		loc.Key += "/" + escape(belowHome(s.Name, raw.Origin.Home))
	}
	if loc.Key != "" {
		loc.KeyFormat = KeyJSONPointer
	}
	return loc, anchor, err
}

// fileSegments is segs without the doc member of a settings node, which
// holds the whole file: the key as the file has it. The anchor keeps the
// model pointer: the fingerprints in existing baselines and suppressions were
// computed with it.
func fileSegments(n model.Node, segs []Segment) []Segment {
	if n.Kind == parse.KindSettings && len(segs) > 0 && segs[0].Name == "doc" {
		return segs[1:]
	}
	return segs
}

// maxRelated is the most related locations of a finding (scan-engine §5.1).
const maxRelated = 10

// unitLocations is the location of an aggregate: unit finding: the file of
// the first hit at line 1, and the files of the other hits of the group at
// line 1, each once and in group order, at most maxRelated (scan-engine
// §5.1). A hit without a usable path fails the finding.
func unitLocations(raw Raw) (Location, []Location, error) {
	first, err := locationPath(raw.Hit.Node.File, raw.Hit.Node.Scope)
	if err != nil {
		return Location{}, nil, err
	}
	seen := map[string]bool{first: true}
	var related []Location
	for _, h := range raw.Others {
		p, err := locationPath(h.Node.File, h.Node.Scope)
		if err != nil {
			return Location{}, nil, err
		}
		if !seen[p] && len(related) < maxRelated {
			related = append(related, Location{Path: p, StartLine: 1})
		}
		seen[p] = true
	}
	return Location{Path: first, StartLine: 1}, related, nil
}

// end returns the end line and column of span: the position of its End byte,
// counted from its start position over src as the parser counts (a line feed
// starts a new line; every other code point is one column), so the end is
// exclusive like a SARIF endColumn. It returns 0, 0 (absent) when src is
// missing or the span has no start or does not lie in src.
func end(span model.Loc, src []byte) (line, col int) {
	if src == nil || span.Line < 1 || span.Col < 1 || span.Offset < 0 || span.End <= span.Offset || span.End > len(src) {
		return 0, 0
	}
	line, col = span.Line, span.Col
	for _, c := range src[span.Offset:span.End] {
		switch {
		case c == '\n':
			line, col = line+1, 1
		case utf8.RuneStart(c):
			col++
		}
	}
	return line, col
}

// locationPath returns location.path (scan-engine §5.3): / separators and
// no leading ./. Only a managed file may have an absolute path, and no path
// leaves its root. Discovery reports paths with / separators on every
// system, so a backslash is a character of a POSIX file name and is kept,
// except in an absolute Windows path (C:\ or \\server).
func locationPath(file string, scope model.Scope) (string, error) {
	p := file
	if strings.HasPrefix(p, `\\`) || (len(p) > 1 && p[1] == ':') {
		p = strings.ReplaceAll(p, `\`, "/")
	}
	for strings.HasPrefix(p, "./") {
		p = p[2:]
	}
	if !nfcKnown(p) {
		return "", ErrNotNFC
	}
	absolute := strings.HasPrefix(p, "/") || (len(p) > 1 && p[1] == ':')
	if p == "" || (absolute && scope != model.ScopeManaged) || slices.Contains(strings.Split(p, "/"), "..") {
		return "", fmt.Errorf("%w: path", ErrLocation)
	}
	return p, nil
}

// segments splits the pointer of a value in its node and marks the array
// indices, which the pointer alone does not tell from member names.
func segments(root model.Value, pointer string) ([]Segment, error) {
	if pointer == "" {
		return nil, nil
	}
	if pointer[0] != '/' {
		return nil, fmt.Errorf("%w: pointer", ErrLocation)
	}
	var out []Segment
	v := root
	for _, tok := range strings.Split(pointer[1:], "/") {
		name := strings.ReplaceAll(strings.ReplaceAll(tok, "~1", "/"), "~0", "~")
		if v.Kind() == model.KindList {
			items := v.Items()
			i, err := strconv.Atoi(name)
			if err != nil || i < 0 || i >= len(items) {
				return nil, fmt.Errorf("%w: pointer", ErrLocation)
			}
			out, v = append(out, Segment{Name: name, Index: true}), items[i]
			continue
		}
		next, st := v.Get(name)
		if st != model.StatusFound {
			return nil, fmt.Errorf("%w: pointer", ErrLocation)
		}
		out, v = append(out, Segment{Name: name}), next
	}
	return out, nil
}

// evidence computes the evidence fields of a hit (scan-engine §4.4, §5.4).
func evidence(fields map[string]rules.Evidence, raw Raw) (map[string]any, error) {
	out := make(map[string]any, len(fields))
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		e := fields[name]
		v, err := source(e.From, raw)
		if e.From == "detector" && raw.Hit.Detector != nil {
			// An Unknown field is null; one the detector did not supply is a
			// broken contract between the rule and the detector.
			var supplied bool
			if v, supplied = raw.Hit.Detector.Evidence[name]; supplied {
				err = nil
			} else {
				err = fmt.Errorf("%w: field not supplied by the detector", ErrEvidence)
			}
		}
		if err == nil {
			out[name], err = apply(e.Fn, v, cmp.Or(e.MaxLength, maxEvidence))
		}
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// source returns the value that an evidence field is computed from. A value
// that is absent or Unknown is null.
func source(from string, raw Raw) (model.Value, error) {
	var none model.Loc
	switch {
	case from == "value":
		return raw.Hit.Value, nil
	case from == "value_pointer":
		return model.NewString(raw.Hit.Pointer, "", none), nil
	case from == "each_key":
		return model.NewString(raw.Hit.EachKey, "", none), nil
	case from == "branch":
		return model.NewString(raw.Branch, "", none), nil
	case strings.HasPrefix(from, "literal:"):
		return model.NewString(strings.TrimPrefix(from, "literal:"), "", none), nil
	case strings.HasPrefix(from, "let:"):
		// A let that is Unknown or not bound is null, as in rules.Plan.Fields.
		if tri := raw.Lets[strings.TrimPrefix(from, "let:")]; tri != rules.Unknown {
			return model.NewBool(tri == rules.True, none), nil
		}
		return model.NewNull(none), nil
	case strings.HasPrefix(from, "path:"):
		res, err := raw.Hit.Node.Resolve(strings.TrimPrefix(from, "path:"))
		if err != nil {
			return model.Value{}, fmt.Errorf("%w: path", ErrEvidence)
		}
		return resolved(res), nil
	case strings.HasPrefix(from, "scan:"):
		res, err := model.Resolve(raw.Scan, strings.TrimPrefix(from, "scan:"))
		if err != nil {
			return model.Value{}, fmt.Errorf("%w: scan pointer", ErrEvidence)
		}
		return resolved(res), nil
	}
	return model.Value{}, fmt.Errorf("%w: evidence source", ErrUnsupported)
}

// resolved is the evidence value of a pointer, as rules.Plan.Fields has it:
// the one value it reaches, the list of several, and null when it reaches
// none or also an Unknown, so that a partial list is never shown as whole.
func resolved(res model.Resolution) model.Value {
	var none model.Loc
	if len(res.Unknown) > 0 || len(res.Hits) == 0 {
		return model.NewNull(none)
	}
	if len(res.Hits) == 1 {
		return res.Hits[0].Value
	}
	values := make([]model.Value, len(res.Hits))
	for i, h := range res.Hits {
		values[i] = h.Value
	}
	return model.NewList(values, none)
}

// truthy is fn bool, truthiness as rules.Plan.Fields (scan-engine §4.4):
// false for false, 0, "" and an empty list or map, true for every other
// known value. Null is null here, not false: the sources of this package
// give null for an absent value and for an undecided let.
func truthy(v model.Value) any {
	switch v.Kind() {
	case model.KindBool:
		b, _ := v.Bool()
		return b
	case model.KindInt:
		i, _ := v.Int()
		return i != 0
	case model.KindString:
		s, _ := v.Str() // never "" for a secret probe
		return s != ""
	case model.KindList, model.KindMap:
		return v.Len() > 0
	case model.KindNull, model.KindUnknown:
	}
	return nil
}

// apply applies the function of an evidence field. Every string it returns
// is redacted and cut to limit characters. secret_summary, sha256 and host
// are total (scan-engine §4.4, as rules.Plan.Fields): where they do not
// apply (no secret probe, no plain string, no URL, an absent value) the field
// is null, never the raw or the redacted value.
func apply(fn string, v model.Value, limit int) (any, error) {
	s, isString := v.Str()
	probe, isSecret := v.Secret()
	text := isString && !isSecret
	switch fn {
	case "", "none", "redact":
		return plain(v, limit), nil
	case "keys":
		if v.Kind() != model.KindMap {
			return nil, nil
		}
		keys := make([]string, 0, v.Len())
		for _, m := range v.Members() {
			keys = append(keys, cut(secrets.Redact(m.Key), limit))
		}
		slices.Sort(keys)
		keys = keys[:min(len(keys), maxEvidenceItems)]
		out := make([]any, len(keys))
		for i, key := range keys {
			out[i] = key
		}
		return out, nil
	case "bool":
		return truthy(v), nil
	case "secret_summary":
		if !isSecret {
			return nil, nil
		}
		return probe.Summary(), nil
	case "sha256":
		// The full digest of a secret is never output (scan-engine §5.4).
		if !text {
			return nil, nil
		}
		sum := sha256.Sum256([]byte(s))
		return "sha256:" + hex.EncodeToString(sum[:]), nil
	case "host":
		u, err := url.Parse(s)
		if !text || err != nil || u.Scheme == "" || u.Hostname() == "" {
			return nil, nil
		}
		return cut(secrets.Redact(strings.ToLower(u.Hostname())), limit), nil
	case "dotted":
		if !isString || !strings.HasPrefix(s, "/") {
			return plain(v, limit), nil
		}
		parts := strings.Split(s[1:], "/")
		for i, p := range parts {
			parts[i] = strings.ReplaceAll(strings.ReplaceAll(p, "~1", "/"), "~0", "~")
		}
		return cut(secrets.Redact(strings.Join(parts, ".")), limit), nil
	}
	return nil, fmt.Errorf("%w: evidence function", ErrUnsupported)
}

// plain converts a model value into JSON types. A secret probe becomes its
// redacted form <secret:pattern>; Unknown becomes nil.
func plain(v model.Value, limit int) any {
	switch v.Kind() {
	case model.KindBool:
		b, _ := v.Bool()
		return b
	case model.KindInt:
		i, _ := v.Int()
		return i
	case model.KindString:
		s, _ := v.Str()
		if _, ok := v.Secret(); ok {
			return s // already the redacted form
		}
		return cut(secrets.Redact(s), limit)
	case model.KindList:
		out := []any{}
		for _, it := range v.Items()[:min(v.Len(), maxEvidenceItems)] {
			out = append(out, plain(it, limit))
		}
		return out
	case model.KindMap:
		out := map[string]any{}
		for _, m := range v.Members()[:min(v.Len(), maxEvidenceItems)] {
			out[cut(secrets.Redact(m.Key), limit)] = plain(m.Value, limit)
		}
		return out
	case model.KindNull, model.KindUnknown:
	}
	return nil
}

// redactMessage redacts a message as free text (scan-engine.md §5.4 step 3).
// A probe form <secret:pattern> of a pattern of the table holds no secret
// material, but Redact and the last-line scan of §5.4 step 5 would read it as
// an assignment to "secret" and lose the pattern name; it is written in the
// log form [REDACTED:pattern] instead. The text between two forms is
// redacted on its own; any other <secret:...> text is redacted as text.
func redactMessage(msg string) string {
	const open = "<secret:"
	var b strings.Builder
	start := 0
	for i := 0; ; {
		k := strings.Index(msg[i:], open)
		if k < 0 {
			break
		}
		k += i
		name, _, ok := strings.Cut(msg[k+len(open):], ">")
		if !ok || !slices.ContainsFunc(secrets.Patterns(), func(p secrets.Pattern) bool { return p.ID == name }) {
			i = k + 1
			continue
		}
		b.WriteString(secrets.Redact(msg[start:k]) + "[REDACTED:" + name + "]")
		start = k + len(open) + len(name) + 1
		i = start
	}
	return b.String() + secrets.Redact(msg[start:])
}

// cut returns the first limit characters of s; limit 0 means no limit.
func cut(s string, limit int) string {
	if r := []rune(s); limit > 0 && len(r) > limit {
		return string(r[:limit])
	}
	return s
}

// markerPatterns match a redaction marker: a token that secrets.Redact writes,
// in the log or the display form, and the probe form <secret:pattern>.
var markerPatterns = sync.OnceValues(func() (token, probe *regexp.Regexp) { //nolint:gochecknoglobals // immutable, compiled once
	return regexp.MustCompile(`\[REDACTED:[A-Za-z0-9_.:-]{1,80}(?: (?:[^\s\]]{1,4}… )?len=[0-9]+ sha256:[0-9a-f]{8})?\]`),
		regexp.MustCompile(`<secret:[A-Za-z0-9_.:-]{1,80}>`)
})

// cutMessage is cut for a message and the values in it: a cut that would go
// through a redaction marker is made before the marker (guard-classification
// §8.4). Evidence fields use cut, as rules.Plan.Fields does.
func cutMessage(s string, limit int) string {
	short := cut(s, limit)
	if len(short) == len(s) {
		return s
	}
	token, probe := markerPatterns()
	for _, re := range []*regexp.Regexp{token, probe} {
		for _, m := range re.FindAllStringIndex(s, -1) {
			if m[0] < len(short) && len(short) < m[1] {
				return s[:m[0]]
			}
		}
	}
	return short
}

// expand replaces every {{field}} and {{field.member}} of a template by the
// evidence field, cut to limit characters. The template is a message or a
// discriminator, which text renders differently.
func expand(tmpl string, ev map[string]any, limit int, message bool) (string, error) {
	var b strings.Builder
	for {
		i := strings.Index(tmpl, "{{")
		if i < 0 {
			break
		}
		j := strings.Index(tmpl[i:], "}}")
		if j < 0 {
			break
		}
		name, member, _ := strings.Cut(strings.TrimSpace(tmpl[i+2:i+j]), ".")
		v, ok := ev[name]
		if !ok {
			return "", fmt.Errorf("%w: unknown field", ErrTemplate)
		}
		s, err := text(v, member, message)
		if err != nil {
			return "", err
		}
		b.WriteString(tmpl[:i] + cutMessage(s, limit))
		tmpl = tmpl[i+j+2:]
	}
	return b.String() + tmpl, nil
}

// text renders an evidence field, or one member of it, for a template: a
// string as it is, any other value as JSON. A secret summary is refused unless
// the template is a message: a discriminator never holds secret material. The
// JSON of a message has no HTML escapes, so that redactMessage recognises the
// probe form <secret:pattern> in a list; that of a discriminator has them,
// because existing fingerprints were computed with them.
func text(v any, member string, message bool) (string, error) {
	if s, ok := v.(secrets.Summary); ok {
		fields := map[string]string{"pattern": s.Pattern, "prefix4": s.Prefix4, "length": strconv.Itoa(s.Length), "sha256_8": s.SHA256Prefix}
		if out, ok := fields[member]; ok && message {
			return out, nil
		}
		return "", fmt.Errorf("%w: secret summary", ErrTemplate)
	}
	if member != "" {
		m, _ := v.(map[string]any)
		if _, ok := m[member]; !ok {
			return "", fmt.Errorf("%w: unknown member", ErrTemplate)
		}
		v = m[member]
	}
	if s, ok := v.(string); ok {
		return s, nil
	}
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(!message)
	if err := enc.Encode(v); err != nil {
		return "", fmt.Errorf("%w: field does not render", ErrTemplate)
	}
	return strings.TrimSuffix(b.String(), "\n"), nil
}

// detectorLocation returns the location of a detector hit and the anchor of
// its fingerprint. home is written as ~ in a project key of ~/.claude.json,
// as in locate, so that neither depends on the machine.
func detectorLocation(at rules.Location, home string) (Location, string, error) {
	path, err := locationPath(at.Path, model.ScopeUser)
	if err != nil {
		return Location{}, "", err
	}
	loc := Location{Path: path, StartLine: at.Line}
	if at.Pointer == "" {
		return loc, anchorFile, nil
	}
	if !strings.HasPrefix(at.Pointer, "/") {
		return Location{}, "", ErrLocation
	}
	loc.KeyFormat = KeyJSONPointer
	var segs []Segment
	for _, tok := range strings.Split(at.Pointer[1:], "/") {
		name := strings.ReplaceAll(strings.ReplaceAll(tok, "~1", "/"), "~0", "~")
		segs = append(segs, Segment{Name: name})
		loc.Key += "/" + escape(belowHome(name, home))
	}
	anchor, err := keyAnchor(segs, home)
	return loc, anchor, err
}

// commandSource is internal provenance, never report evidence. A hook uses
// its command's full position: line alone cannot distinguish inline handlers.
// Other executable entries use their source reference within the file.
type commandSource struct {
	unit, client, file, kind, ref string
	line, column                  int
}

func sourceString(v model.Value, name string) string {
	field, _ := v.Get(name)
	s, _ := field.Str()
	return s
}

func sourceInt(v model.Value, name string) int {
	field, _ := v.Get(name)
	n, _ := field.Int()
	return int(n)
}

func commandNodeSource(n model.Node) commandSource {
	root := n.Root()
	s := commandSource{unit: n.Unit, client: n.Client, file: n.File, kind: sourceString(root, "source_kind"), ref: sourceString(root, "source_ref")}
	command, _ := root.Get("command_line")
	s.line, s.column = command.Loc().Line, command.Loc().Col
	if s.kind == "followed_script" {
		by, _ := root.Get("invoked_by")
		s.file, s.kind, s.ref = sourceString(by, "file"), sourceString(by, "source_kind"), sourceString(by, "source_ref")
		s.line, s.column = sourceInt(by, "line"), sourceInt(by, "column")
	}
	return normalSource(s)
}

func normalSource(s commandSource) commandSource {
	if s.kind == "hook" {
		s.ref = ""
		if s.line < 1 || s.column < 1 {
			return commandSource{}
		}
	} else {
		s.line, s.column = 0, 0
		if s.ref == "" {
			return commandSource{}
		}
		s.ref = "/" + strings.TrimPrefix(s.ref, "/")
	}
	if s.unit == "" || s.client == "" || s.file == "" || s.kind == "" {
		return commandSource{}
	}
	return s
}

// commandProvenance carries invoked_by through Build, independently of the
// rule's public evidence. Commands supplies the patterns and the script of a
// hit on another node: a hook, a settings key or an MCP entry.
func commandProvenance(f *Finding, raw Raw) {
	n := raw.Hit.Node
	if n.Kind == "command" {
		f.commandSource = commandNodeSource(n)
		f.commandFacts(n)
		return
	}
	s := commandSource{unit: n.Unit, client: n.Client, file: n.File}
	switch n.Kind {
	case "hook":
		command, _ := n.Root().Get("command_line")
		s.kind, s.line, s.column = "hook", command.Loc().Line, command.Loc().Col
	case "mcp_server":
		// An entry has a launch and a helper command; the rule decides which
		// of them its finding is about.
		s.kind, s.ref = "mcp_server", sourceString(n.Root(), "key")
		if f.RuleID == "SCN-508" {
			helpers, _ := n.Root().Get("helper_commands")
			if len(helpers.Items()) == 0 || s.ref == "" {
				return
			}
			s.kind, s.ref = "helper", s.ref+"/"+sourceString(helpers.Items()[0], "key")
		}
	case "settings":
		s.ref = strings.TrimPrefix(raw.Hit.Pointer, "/doc")
		switch {
		case s.ref == "/notify":
			s.kind = "notify"
		case strings.HasSuffix(s.ref, "/http_headers_helper"):
			s.kind = "helper"
		case strings.HasSuffix(s.ref, "/command") && strings.HasPrefix(s.ref, "/mcp_servers/"):
			s.kind, s.ref = "mcp_server", strings.TrimSuffix(s.ref, "/command")
		default:
			return
		}
	default:
		return
	}
	f.commandSource = normalSource(s)
	if f.commandSource == (commandSource{}) {
		return
	}
	for _, command := range raw.Commands {
		if command.Kind != "command" || sourceString(command.Root(), "source_kind") == "followed_script" {
			continue
		}
		if f.commandSource == commandNodeSource(command) {
			f.commandFacts(command)
			return
		}
	}
}

// commandFacts sets the patterns and the scripts of the command node n.
func (f *Finding) commandFacts(n model.Node) {
	root := n.Root()
	patterns, _ := root.Get("dangerous_patterns")
	f.commandPatterns, _ = plain(patterns, maxEvidence).([]any)
	if sourceString(root, "source_kind") == "followed_script" {
		f.followedScript = n.File
		return
	}
	tracked, _ := root.Get("runs_tracked_script")
	if runs, ok := tracked.Bool(); ok && runs {
		f.runsScript = sourceString(root, "script_path")
	}
}

func collectingRule(id string) bool {
	switch id {
	case "SCN-101", "SCN-107", "SCN-201", "SCN-203", "SCN-303", "SCN-505", "SCN-508":
		return true
	default:
		return false
	}
}

// sameCommand reports whether the SCN-701 finding danger comes from the entry
// that collector reports: the same command, or a line of the tracked script
// that the entry runs. The model follows a script once per unit and names only
// its first invoker, so every other invoker is matched by the script.
func sameCommand(collector, danger Finding) bool {
	if collector.commandSource == (commandSource{}) || danger.commandSource == (commandSource{}) {
		return false
	}
	return collector.commandSource == danger.commandSource ||
		(danger.followedScript != "" && collector.Unit == danger.Unit && collector.runsScript == danger.followedScript)
}

// linkCommandSources adds SCN-701's directional provenance and merges the
// originating command's pattern evidence without mutating scored input.
// Only a collector that an SCN-701 finding links to gets the merged
// dangerous_patterns; any other keeps exactly the evidence its rule declares.
func linkCommandSources(fs []Scored, out []Final, related [][]Related) {
	for i, f := range fs {
		if !collectingRule(f.Finding.RuleID) {
			continue
		}
		patterns, linked := slices.Clone(f.Finding.commandPatterns), false
		for j, g := range fs {
			if g.Finding.RuleID != "SCN-701" || !sameCommand(f.Finding, g.Finding) {
				continue
			}
			linked = true
			related[j] = append(related[j], Related{RuleID: f.Finding.RuleID, Fingerprint: f.Finding.Fingerprint, Relation: "source_of"})
			patterns = append(patterns, g.Finding.commandPatterns...)
		}
		if !linked {
			continue
		}
		// JSON object keys are sorted; this yields stable, deduplicated pattern maps.
		key := func(v any) string { b, _ := json.Marshal(v); return string(b) }
		slices.SortFunc(patterns, func(a, b any) int { return strings.Compare(key(a), key(b)) })
		patterns = slices.CompactFunc(patterns, func(a, b any) bool { return key(a) == key(b) })
		out[i].Evidence = maps.Clone(out[i].Evidence)
		if out[i].Evidence == nil {
			out[i].Evidence = map[string]any{}
		}
		if patterns == nil {
			patterns = []any{}
		}
		out[i].Evidence["dangerous_patterns"] = patterns
	}
}
