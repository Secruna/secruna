// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/secruna/secruna/pkg/action"
)

// Codes of policy-language A.9 that Merge reports. A value that draws one of them is
// ignored, so it changes nothing that a higher layer set (A.2.1).
const (
	CodeLayerKey = "POL-E020" // key not allowed in this layer
	CodeDefined  = "POL-E024" // name already defined by a higher layer
	CodeLooser   = "POL-E025" // a default less strict than the value effective above
	CodeRegistry = "POL-E026" // identity pin or tool decision against a higher layer
	CodeTopOnly  = "POL-W020" // key honoured in the top layer only
)

// ranks is the number of layers; a table of a fold has one entry per layer prefix and one
// for no layer at all.
const ranks = 6

// rank orders the layers by authority, highest first (A.2). The system file is processed as
// a layer directly below org. An unknown layer has rank -1.
func rank(l Layer) int {
	return slices.Index([]Layer{LayerBuiltin, LayerOrg, LayerSystem, LayerTeam, LayerRepo, LayerUser}, l)
}

// Source is one document of a merge with what only its source knows.
type Source struct {
	Doc  *Document
	Team string // the team name of an overlay; it forms the qualifier team:<name>/
}

// MergeOptions are what the caller knows about the device.
type MergeOptions struct {
	// RepoTrusted says that the content hash of the repository document is in the trust
	// store (A.6). Without it a repository document takes no part.
	RepoTrusted bool
	// StageMode is the mode of the selected rollout stage; when set it replaces the mode of
	// the organisation document and of every overlay (A.2.1, mode).
	StageMode Mode
}

// EffectiveLayer is one document that takes part in the effective policy.
type EffectiveLayer struct {
	Layer     Layer
	Qualifier string // the prefix of its rule ids: org/, system/, team:<name>/, repo/, user/
	Mode      Mode   // the default mode of its rules
	// Doc is a copy of the document without what its layer may not set (POL-E020): its rules,
	// unattended rules, exceptions and time zone are kept per layer for the evaluation.
	Doc *Document
}

// EffectiveSettings are the merged settings scalars (A.2.1).
type EffectiveSettings struct {
	OnError                 string // block, allow
	AllowPause              bool
	PauseCooldown           bool
	AllowAgentIntrospection bool
}

// EffectiveNative are the merged native locks (A.2.1).
type EffectiveNative struct {
	LockBypassModes  bool
	ManagedHooksOnly bool
}

// LayerClassify is a classify entry with the layer that wrote it, so that the classifier can
// refuse a downgrade of a built-in class that AllowClassifyDowngrade does not permit.
type LayerClassify struct {
	Layer Layer
	Entry ClassifyEntry
}

// Effective is the effective policy of A.2: what the layers set after the merge of A.2.1.
// Every value that a layer was not allowed to set is left out and reported in Diagnostics.
// The caller gives Merge the overlays that apply (A.2.2, Matcher.Applies).
type Effective struct {
	Layers      []EffectiveLayer // highest authority first, in the order of C.6
	Top         Layer            // the top layer; empty without a document below builtin
	Mode        Mode             // the policy mode: of defaults, the registry and builtin
	RepoSkipped bool             // a repository document was given and not trusted

	Settings               EffectiveSettings
	Native                 EffectiveNative
	Scopes                 map[string][]string // for Sets.Scopes; expanded by NewMatcher (A.4.1)
	Hosts                  map[string][]string
	Freezes                []Freeze
	Windows                map[string]Window
	Secrets                Secrets
	Classify               []LayerClassify
	AllowClassifyDowngrade []ClassifyDowngrade
	ClassifyScope          ClassifyScope

	Diagnostics []Diagnostic // errors and warnings, by layer and then by position

	// relaxer is the top layer when it may relax a product default, secrets or classify_scope;
	// empty when the top layer is team or repo, which never relax (SEC-34, A.6).
	relaxer Layer

	defaults [ranks + 1]table             // the folds of A.4.3; entry n covers the layers of rank below n
	registry [ranks + 1]map[string]server // the registry of A.4.4, likewise
}

// merger holds the state of one Merge.
type merger struct {
	e         *Effective
	diags     [][]Diagnostic // per layer
	owners    map[string]int // namespace and name to the layer that defined it; -1 is builtin
	onErrorBy string         // the highest layer that set settings.on_error
	pauseBy   string         // the highest layer that set settings.allow_pause: false
	introSet  bool           // a layer set settings.allow_agent_introspection
}

// Merge builds the effective policy from the documents of the layers (A.2, A.2.1). The layer
// of a document is the one Parse was given. It never fails: a nil document, a document of no
// layer and an untrusted repository document take no part, and a value that a layer may not
// set is ignored and reported. The layers are sorted by rank, qualifier, file name and, last,
// by their JSON content, so the result does not depend on the order of the sources: only
// identical documents keep their input order, and they merge the same way in either order.
func Merge(sources []Source, opt MergeOptions) *Effective {
	e := &Effective{
		Mode: ModeObserve, Settings: EffectiveSettings{OnError: "block", AllowPause: true},
		Scopes: map[string][]string{}, Hosts: map[string][]string{}, Windows: map[string]Window{},
	}

	for _, s := range sources {
		switch {
		case s.Doc == nil || rank(s.Doc.Layer) < 0:
			continue
		case s.Doc.Layer == LayerRepo && !opt.RepoTrusted:
			e.RepoSkipped = true
			continue
		}

		l := EffectiveLayer{Layer: s.Doc.Layer, Qualifier: string(s.Doc.Layer) + "/", Mode: s.Doc.Mode, Doc: s.Doc}
		if l.Layer == LayerTeam {
			l.Qualifier = "team:" + token(s.Team) + "/"
		}

		if opt.StageMode != "" && (l.Layer == LayerOrg || l.Layer == LayerTeam) {
			l.Mode = opt.StageMode
		}

		if l.Mode != ModeEnforce {
			l.Mode = ModeObserve
		}

		e.Layers = append(e.Layers, l)
	}

	sortLayers(e.Layers)

	for _, l := range e.Layers {
		if e.Top == "" && l.Layer != LayerBuiltin {
			e.Top = l.Layer
		}

		if l.Layer == e.Top && l.Mode == ModeEnforce {
			e.Mode = ModeEnforce
		}
	}

	if e.Top != LayerTeam && e.Top != LayerRepo {
		e.relaxer = e.Top
	}

	m := &merger{e: e, diags: make([][]Diagnostic, len(e.Layers)), owners: map[string]int{}}
	for _, name := range []string{action.ScopeWorkspace, action.ScopeHome, action.ScopeTemp, action.ScopeSecrets, action.ScopeGuard} {
		m.owners["scopes\x00"+name] = -1
	}

	for i := range e.Layers {
		m.restrict(i)
		m.scalars(i)
		m.names(i)
		m.content(i)
	}

	m.foldDefaults()
	m.mergeRegistry()

	for _, diags := range m.diags {
		slices.SortStableFunc(diags, func(a, b Diagnostic) int {
			return cmp.Or(cmp.Compare(a.Line, b.Line), cmp.Compare(a.Column, b.Column))
		})

		e.Diagnostics = append(e.Diagnostics, diags...)
	}

	return e
}

// sortLayers orders the layers by rank, qualifier and file name; the JSON content of the
// document breaks a tie (a marshal error, which the model's types do not produce, gives its
// text). Only documents that tie are encoded, because that costs more than the merge itself.
func sortLayers(layers []EffectiveLayer) {
	encoded := map[*Document]string{}
	content := func(d *Document) string {
		if _, done := encoded[d]; !done {
			b, err := json.Marshal(d)
			if err != nil {
				b = []byte(err.Error())
			}

			encoded[d] = string(b)
		}

		return encoded[d]
	}

	slices.SortStableFunc(layers, func(a, b EffectiveLayer) int {
		if c := cmp.Or(cmp.Compare(rank(a.Layer), rank(b.Layer)), cmp.Compare(a.Qualifier, b.Qualifier),
			cmp.Compare(a.Doc.File, b.Doc.File)); c != 0 {
			return c
		}

		return cmp.Compare(content(a.Doc), content(b.Doc))
	})
}

// report adds a message about the key that the JSON pointer names in the document of layer i.
func (m *merger) report(i int, code, pointer, message string) {
	d := m.e.Layers[i].Doc
	line, column, _ := d.Position(pointer)
	m.diags[i] = append(m.diags[i], Diagnostic{File: d.File, Line: line, Column: column, Code: code, Message: message})
}

// by names layer i in a message; -1 is the builtin layer.
func (m *merger) by(i int) string {
	if i < 0 {
		return string(LayerBuiltin)
	}

	return strings.TrimSuffix(m.e.Layers[i].Qualifier, "/")
}

// pointer is the JSON pointer of a dotted key such as settings.on_error.
func pointer(key string) string { return "/" + strings.ReplaceAll(key, ".", "/") }

// token escapes a name of the document for a JSON pointer.
func token(name string) string {
	return strings.ReplaceAll(strings.ReplaceAll(name, "~", "~0"), "/", "~1")
}

// restrict replaces the document of layer i by a copy without the keys that the "Sets" column
// of A.2.1 does not give to its layer, and reports each as POL-E020. skip_native_prompt is
// not for team and repository layers (A.3.1). Neither is settings.on_error: allow; a team or
// repository layer may set on_error: block (A.6).
func (m *merger) restrict(i int) {
	l := &m.e.Layers[i]
	d := *l.Doc
	l.Doc = &d

	deny := func(present bool, key string, allowed ...Layer) bool {
		if !present || slices.Contains(allowed, l.Layer) {
			return false
		}

		m.report(i, CodeLayerKey, pointer(key), key+" cannot be set in the "+string(l.Layer)+" layer")

		return true
	}

	if deny(d.ChangeComment != "", "change_comment", LayerOrg, LayerTeam) {
		d.ChangeComment = ""
	}

	if deny(d.AppliesTo != nil, "applies_to", LayerTeam) {
		d.AppliesTo = nil
	}

	if deny(len(d.AllowClassifyDowngrade) > 0, "allow_classify_downgrade", LayerOrg, LayerSystem) {
		d.AllowClassifyDowngrade = nil
	}

	if deny(len(d.Exceptions) > 0, "exceptions", LayerOrg, LayerTeam, LayerRepo, LayerUser) {
		d.Exceptions = nil
	}

	if d.Settings != nil {
		s := *d.Settings
		if deny(s.OnError != "" && s.OnError != "block", "settings.on_error", LayerOrg, LayerSystem, LayerUser) {
			s.OnError = ""
		}

		if deny(s.AllowAgentIntrospection != nil, "settings.allow_agent_introspection", LayerOrg, LayerSystem) {
			s.AllowAgentIntrospection = nil
		}

		d.Settings = &s
	}

	if d.Native != nil {
		n := *d.Native
		if deny(n.LockBypassModes != nil, "native.lock_bypass_modes", LayerOrg, LayerSystem, LayerUser) {
			n.LockBypassModes = nil
		}

		if deny(n.ManagedHooksOnly != nil, "native.managed_hooks_only", LayerOrg, LayerSystem) {
			n.ManagedHooksOnly = nil
		}

		d.Native = &n
	}

	if l.Layer != LayerTeam && l.Layer != LayerRepo {
		return
	}

	d.Rules, d.Exceptions = slices.Clone(d.Rules), slices.Clone(d.Exceptions)
	for j := range d.Rules {
		m.noSkip(i, &d.Rules[j].Then, fmt.Sprintf("/rules/%d/then", j))
	}

	for j := range d.Exceptions {
		m.noSkip(i, &d.Exceptions[j].Then, fmt.Sprintf("/exceptions/%d/then", j))
	}

	if d.Unattended != nil {
		u := *d.Unattended
		u.Rules = slices.Clone(u.Rules)

		for j := range u.Rules {
			m.noSkip(i, &u.Rules[j].Then, fmt.Sprintf("/unattended/rules/%d/then", j))
		}

		d.Unattended = &u
	}
}

// noSkip removes skip_native_prompt from a decision of a team or repository layer.
func (m *merger) noSkip(i int, t *Then, at string) {
	if t.SkipNativePrompt {
		t.SkipNativePrompt = false
		m.report(i, CodeLayerKey, at, "skip_native_prompt cannot be set in the "+string(m.e.Layers[i].Layer)+" layer")
	}
}

// scalars merges settings and native of layer i (A.2.1): on_error is the value of the
// highest layer that sets it and a lower layer may only change it to block; allow is honoured
// only from a top layer that may relax, as a default (FR-3.1, A.4.3); allow_pause is a
// logical AND, and true below a layer that set false is POL-E025 (A.6, re-allow pausing);
// allow_agent_introspection is decided by the highest layer that sets it; the
// other keys are a logical OR.
func (m *merger) scalars(i int) {
	d, s, n := m.e.Layers[i].Doc, &m.e.Settings, &m.e.Native
	isTrue := func(b *bool) bool { return b != nil && *b }

	if st := d.Settings; st != nil {
		switch allow := st.OnError == "allow"; {
		case st.OnError == "":
		case !allow:
			s.OnError, m.onErrorBy = "block", cmp.Or(m.onErrorBy, m.by(i))
		case m.onErrorBy == "" && m.e.Layers[i].Layer == m.e.relaxer:
			s.OnError, m.onErrorBy = "allow", m.by(i)
		case s.OnError != "allow":
			m.report(i, CodeLooser, "/settings/on_error",
				"settings.on_error: allow is less strict than block set by "+cmp.Or(m.onErrorBy, "the product defaults"))
		}

		switch {
		case st.AllowPause == nil:
		case !*st.AllowPause:
			s.AllowPause, m.pauseBy = false, cmp.Or(m.pauseBy, m.by(i))
		case !s.AllowPause:
			m.report(i, CodeLooser, "/settings/allow_pause", "settings.allow_pause: true is less strict than false set by "+m.pauseBy)
		}
		s.PauseCooldown = s.PauseCooldown || isTrue(st.PauseCooldown)

		if st.AllowAgentIntrospection != nil && !m.introSet {
			s.AllowAgentIntrospection, m.introSet = *st.AllowAgentIntrospection, true
		}
	}

	if d.Native != nil {
		n.LockBypassModes = n.LockBypassModes || isTrue(d.Native.LockBypassModes)
		n.ManagedHooksOnly = n.ManagedHooksOnly || isTrue(d.Native.ManagedHooksOnly)
	}
}

// claim reports whether layer i may define a name of a namespace. The first document that
// defines a name owns it for every rule of every layer; a later definition is ignored and
// reported as POL-E024 (A.2.1, scopes).
func (m *merger) claim(i int, space, name, at string) bool {
	owner, taken := m.owners[space+"\x00"+name]
	if taken && owner != i {
		m.report(i, CodeDefined, at, clean(name)+" is defined by "+m.by(owner)+"; choose another name")

		return false
	}

	m.owners[space+"\x00"+name] = i

	return true
}

// names merges the named sets of layer i: scopes, host sets, freezes, windows and custom
// secret patterns are unions of names.
func (m *merger) names(i int) {
	d, e := m.e.Layers[i].Doc, m.e

	for _, name := range slices.Sorted(maps.Keys(d.Scopes)) {
		if m.claim(i, "scopes", name, "/scopes/"+token(name)) {
			e.Scopes[name] = d.Scopes[name]
		}
	}

	for _, name := range slices.Sorted(maps.Keys(d.Hosts)) {
		if m.claim(i, "hosts", name, "/hosts/"+token(name)) {
			e.Hosts[name] = d.Hosts[name]
		}
	}

	if d.Time != nil {
		for j, f := range d.Time.Freezes {
			if m.claim(i, "freezes", f.Name, fmt.Sprintf("/time/freezes/%d", j)) {
				e.Freezes = append(e.Freezes, f)
			}
		}

		for _, name := range slices.Sorted(maps.Keys(d.Time.Windows)) {
			if m.claim(i, "windows", name, "/time/windows/"+token(name)) {
				e.Windows[name] = d.Time.Windows[name]
			}
		}
	}

	if d.Secrets != nil {
		for j, c := range d.Secrets.Custom {
			if m.claim(i, "secrets", c.Name, fmt.Sprintf("/secrets/custom/%d", j)) {
				e.Secrets.Custom = append(e.Secrets.Custom, c)
			}
		}
	}
}

// content merges the secrets lists and the classification keys of layer i. What relaxes
// (secrets.disable, secrets.allow, classify_scope.read_roots and writable) is taken from the
// top layer only, never from team or repo (SEC-34), and is POL-W020 elsewhere; the rest is
// concatenated, higher layers first. A classify entry that lowers a built-in class is
// POL-E027 in Validate and left out by Compile (A.6, PR-10), which hold the built-in table.
func (m *merger) content(i int) {
	l, e := m.e.Layers[i], m.e
	d := l.Doc

	topOnly := func(values []string, key string) []string {
		if len(values) > 0 && l.Layer != e.relaxer {
			m.report(i, CodeTopOnly, pointer(key), key+" is honoured in the top layer only")

			return nil
		}

		return values
	}

	if s := d.Secrets; s != nil {
		e.Secrets.Disable = append(e.Secrets.Disable, topOnly(s.Disable, "secrets.disable")...)
		e.Secrets.Allow = append(e.Secrets.Allow, topOnly(s.Allow, "secrets.allow")...)
	}

	for _, c := range d.Classify {
		e.Classify = append(e.Classify, LayerClassify{Layer: l.Layer, Entry: c})
	}

	e.AllowClassifyDowngrade = append(e.AllowClassifyDowngrade, d.AllowClassifyDowngrade...)

	if cs := d.ClassifyScope; cs != nil {
		e.ClassifyScope.ReadOnly = append(e.ClassifyScope.ReadOnly, cs.ReadOnly...)
		e.ClassifyScope.ReadRoots = append(e.ClassifyScope.ReadRoots, topOnly(cs.ReadRoots, "classify_scope.read_roots")...)
		e.ClassifyScope.Writable = append(e.ClassifyScope.Writable, topOnly(cs.Writable, "classify_scope.writable")...)
	}
}
