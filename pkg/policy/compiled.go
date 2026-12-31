// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	resyntax "regexp/syntax"
	"slices"
	"strings"
)

// ErrCompiled is wrapped by every error of Compile, Encode, Decode, CheckHash, Bind and Hash.
// The error text names what failed and not its value: the texts of this file hold no value of
// a policy or of a file, and Bind wraps the errors of NewPolicy, which do not repeat the glob,
// zone or entry that failed (TestBindErrorHoldsNoValue).
var ErrCompiled = errors.New("policy: no compiled policy")

const (
	compiledSchema = "secruna.compiled-policy/v1"
	// maxCompiledBytes is the largest encoded policy that Encode writes and Decode reads; the
	// cache reads no larger file. 500 rules, 64 scopes and 100 servers of three tools take
	// 0.35 MB; 100 servers of 200 tools, the most the schema allows, take 10 MB and are refused.
	maxCompiledBytes = 8 << 20
)

// CompileNote is one compile note of Part B: what a client cannot express for a rule.
type CompileNote struct {
	RuleID string `json:"rule_id"` // the qualified id
	Client string `json:"client,omitempty"`
	Note   string `json:"note"`
}

// CompileOptions are what the caller of Compile knows and the effective policy does not hold.
type CompileOptions struct {
	// Downgrades returns the ids of the built-in publish and outbound entries of the
	// classification table of the binary that a classify entry lowers (classify.Table.Overlaps,
	// the rows with Lowers). This package does not import the table, so the caller supplies
	// it. Without it, or when it fails, a policy with an entry that could lower a class has no
	// compiled form (guard-classification §6.8 rule 2; fail closed).
	Downgrades     func(LayerClassify) ([]string, error)
	Engine         Engine            // the versions of the data of the binary (A.10 rule 4)
	Digests        map[string]string // Digest of the text of every document, by Document.File; the names are distinct
	InputsDigest   string            // identity of the cache entry; computed by the cache (part G1B)
	CompiledAt     string            // RFC 3339, given by the caller: this package reads no clock
	SecrunaVersion string
	BundleVersion  int // 0 on a device that is not enrolled
	Notes          []CompileNote
}

// CompiledThen is a resolved then (C.6): the decision with its strictness and its route.
type CompiledThen struct {
	Decision         Decision    `json:"decision"`
	Strictness       int         `json:"strictness"`
	Route            string      `json:"route,omitempty"`
	Ask              *AskOptions `json:"ask,omitempty"` // durations in seconds
	SkipNativePrompt bool        `json:"skip_native_prompt,omitempty"`
}

// CompiledRule is one rule or exception in resolved form (C.6).
type CompiledRule struct {
	ID          string          `json:"id"`                    // qualified
	Title       string          `json:"title,omitempty"`       // the rule's name for a person (A.3.3); no effect on evaluation
	Description string          `json:"description,omitempty"` // why the rule exists (A.3.3); no effect on evaluation
	When        json.RawMessage `json:"when"`                  // normal form: set matchers only, keys in order
	Then        CompiledThen    `json:"then"`
	Reason      string          `json:"reason"`
	AgentHint   string          `json:"agent_hint,omitempty"` // appended to the BLOCKED message (A.3)
	Mode        Mode            `json:"mode"`                 // the mode of the rule, or that of its document
	Final       bool            `json:"final,omitempty"`
	RelaxableBy []Layer         `json:"relaxable_by,omitempty"`
	Relaxes     string          `json:"relaxes,omitempty"` // qualified id of the rule it relaxes
	Conditions  int             `json:"conditions"`        // matcher conditions, for the tie-break
	Index       RuleIndex       `json:"index"`
	Unattended  bool            `json:"unattended,omitempty"` // a rule of unattended.rules
}

// CompiledException is one exception: a resolved rule with its validity and its layer.
type CompiledException struct {
	CompiledRule

	Layer        int    `json:"layer"`                   // index into layers
	RelaxesLayer string `json:"relaxes_layer,omitempty"` // as written; checked by POL-E034, not read by the evaluation
	GrantedAt    string `json:"granted_at"`
	Expires      string `json:"expires"`
	Zone         string `json:"zone,omitempty"`
}

// CompiledLayer is one document of the effective policy: its hash input and its rules, those
// of unattended.rules last.
type CompiledLayer struct {
	HashLayer

	Zone  string         `json:"zone,omitempty"` // the zone of its time conditions
	Rules []CompiledRule `json:"rules"`
}

// CompiledServer is one server of the merged MCP registry (A.4.4). A blocked value is the
// implicit final rule <qualifier>/registry.<server>.<key> of the layer that wrote it.
type CompiledServer struct {
	Identity string                   `json:"identity,omitempty"`
	Values   map[string]CompiledEntry `json:"values"` // "default" and "tools.<key>"
}

// CompiledEntry is one decision of the registry with the layer that wrote it.
type CompiledEntry struct {
	Then      CompiledThen `json:"then"`
	Layer     Layer        `json:"layer"`
	Qualifier string       `json:"qualifier"`
}

type compiledTime struct {
	Freezes []Freeze          `json:"freezes"`
	Windows map[string]Window `json:"windows"`
}

type compiledClassify struct {
	Layer Layer         `json:"layer"`
	Entry ClassifyEntry `json:"entry"`
}

type compiledSettings struct {
	OnError                 string `json:"on_error"`
	AllowPause              bool   `json:"allow_pause"`
	PauseCooldown           bool   `json:"pause_cooldown"`
	AllowAgentIntrospection bool   `json:"allow_agent_introspection"`
}

type compiledNative struct {
	LockBypassModes  bool `json:"lock_bypass_modes"`
	ManagedHooksOnly bool `json:"managed_hooks_only"`
}

// Compiled is secruna.compiled-policy/v1 (C.6): the effective policy in resolved form, as the
// cache file holds it. Defaults, UnattendedDefaults and MCP have one entry per layer prefix:
// entry n is the fold over the layers of rank below n. A Compiled evaluates after Bind.
//
// Scopes and HostSets are merged by name but hold the globs as written: ${workspace}, ${home},
// ${temp} and ~ are not expanded, and the built-in scopes are not among them. The identity of
// a cache entry does not name the workspace, so one file is read by calls of several
// workspaces, and a file with the directories of one would protect the wrong ones in another.
// Bind expands the globs for the device and takes the built-in scopes from it.
type Compiled struct {
	Schema                 string                      `json:"schema"`
	PolicyHash             string                      `json:"policy_hash"`
	InputsDigest           string                      `json:"inputs_digest"`
	CompiledAt             string                      `json:"compiled_at"`
	SecrunaVersion         string                      `json:"secruna_version"`
	PolicyMode             Mode                        `json:"policy_mode"`
	TopLayer               Layer                       `json:"top_layer"`
	BundleVersion          int                         `json:"bundle_version"`
	Layers                 []CompiledLayer             `json:"layers"`
	Exceptions             []CompiledException         `json:"exceptions"`
	Scopes                 map[string][]string         `json:"scopes"`
	HostSets               map[string][]string         `json:"host_sets"`
	Defaults               []map[string]Decision       `json:"defaults"`
	UnattendedDefaults     []map[string]Decision       `json:"unattended_defaults"`
	MCP                    []map[string]CompiledServer `json:"mcp"`
	Time                   compiledTime                `json:"time"`
	Classify               []compiledClassify          `json:"classify"`
	AllowClassifyDowngrade []ClassifyDowngrade         `json:"allow_classify_downgrade"`
	ClassifyScope          ClassifyScope               `json:"classify_scope"`
	Secrets                Secrets                     `json:"secrets"`
	Settings               compiledSettings            `json:"settings"`
	Native                 compiledNative              `json:"native"`
	Notes                  []CompileNote               `json:"notes"`

	effective *Effective // what the members say; set by Compile and Decode
	verified  bool       // set by DecodeVerified: the rules of effective lack their when block, which Layers holds
	index     *index     // of the rules of effective; set with it, before a caller can change Layers
	policy    *Policy    // set by Bind
}

// notCompiled is an error of this file; what never holds a value of a policy.
func notCompiled(what string) error { return fmt.Errorf("%w: %s", ErrCompiled, what) }

func validMode(m Mode) bool { return m == ModeEnforce || m == ModeObserve }

// Compile gives the compiled form of an effective policy with its policy_hash. A policy
// without the digest of a document or without the engine numbers, one with a regular
// expression that RE2 refuses, and one with a document whose file name another document has
// too (one digest would stand for two texts) has no compiled form.
func Compile(e *Effective, opt CompileOptions) (*Compiled, error) {
	if e == nil {
		return nil, notCompiled("no effective policy")
	}

	c := &Compiled{
		Schema: compiledSchema, InputsDigest: opt.InputsDigest, CompiledAt: opt.CompiledAt, SecrunaVersion: opt.SecrunaVersion,
		BundleVersion: opt.BundleVersion, Notes: slices.Clone(opt.Notes), effective: e,
	}
	slices.SortStableFunc(c.Notes, func(a, b CompileNote) int {
		return cmp.Or(cmp.Compare(a.RuleID, b.RuleID), cmp.Compare(a.Client, b.Client))
	})

	digests := make([]string, len(e.Layers))
	files := map[string]int{}

	for _, l := range e.Layers {
		files[l.Doc.File]++
	}

	var hashed []HashLayer

	for i, l := range e.Layers {
		digests[i] = opt.Digests[l.Doc.File]
		if l.Layer != LayerBuiltin { // the built-in rules are covered by their engine number
			if files[l.Doc.File] > 1 {
				return nil, notCompiled("two documents have the same file name")
			}

			hashed = append(hashed, HashLayer{Layer: l.Layer, Qualifier: strings.TrimSuffix(l.Qualifier, "/"), SHA256: digests[i], Mode: l.Mode})
		}
	}

	var err error
	if c.PolicyHash, err = Hash(opt.Engine, hashed); err != nil {
		return nil, err
	}

	if err := c.fill(e, digests); err != nil {
		return nil, err
	}

	if c.Classify, err = permitted(c.Classify, e.AllowClassifyDowngrade, opt.Downgrades); err != nil {
		return nil, err
	}

	c.index = newIndex(c)

	return c, nil
}

// permitted is the classify member of C.6: the entries in order, without those that lower a
// built-in publish or outbound entry that allow_classify_downgrade does not permit for the
// layer of the entry. An entry of the highest class lowers nothing.
func permitted(list []compiledClassify, allow []ClassifyDowngrade, lowered func(LayerClassify) ([]string, error)) ([]compiledClassify, error) {
	out := []compiledClassify{}

	for _, x := range list {
		if x.Entry.Class == "outbound" {
			out = append(out, x)

			continue
		}

		if lowered == nil {
			return nil, notCompiled("a classify entry could lower a built-in class and there is no check")
		}

		ids, err := lowered(LayerClassify(x))
		if err != nil {
			return nil, notCompiled("a classify entry cannot be checked against the classification table")
		}

		if !slices.ContainsFunc(ids, func(id string) bool {
			return !slices.ContainsFunc(allow, func(a ClassifyDowngrade) bool { return a.Entry == id && slices.Contains(a.By, x.Layer) })
		}) {
			out = append(out, x)
		}
	}

	return out, nil
}

// fill writes every member that the effective policy gives. Decode calls it too, so that no
// derived member of a file (strictness, route, conditions, index) is trusted.
func (c *Compiled) fill(e *Effective, digests []string) error {
	c.PolicyMode, c.TopLayer, c.Scopes, c.HostSets = e.Mode, e.Top, e.Scopes, e.Hosts
	c.Time = compiledTime{Freezes: e.Freezes, Windows: e.Windows}
	c.Secrets, c.AllowClassifyDowngrade, c.ClassifyScope = e.Secrets, e.AllowClassifyDowngrade, e.ClassifyScope
	c.Settings, c.Native = compiledSettings(e.Settings), compiledNative(e.Native)
	c.Layers, c.Exceptions, c.Classify = make([]CompiledLayer, 0, len(e.Layers)), []CompiledException{}, []compiledClassify{}
	c.Defaults, c.UnattendedDefaults, c.MCP = nil, nil, nil

	for _, x := range e.Classify {
		// Every list present: OneOrMore reads a null as one empty word, so that an entry
		// without subcommand would come back from Decode as one for the empty sub-command.
		x.Entry.Program, x.Entry.Subcommand = orEmpty(x.Entry.Program), orEmpty(x.Entry.Subcommand)
		x.Entry.ArgsMatch, x.Entry.Tags = orEmpty(x.Entry.ArgsMatch), orEmpty(x.Entry.Tags)
		c.Classify = append(c.Classify, compiledClassify(x))
	}

	for _, s := range e.Secrets.Custom {
		if !validRegex(s.Regex) {
			return notCompiled("a secret pattern is not RE2")
		}
	}

	for i, l := range e.Layers {
		out := CompiledLayer{
			HashLayer: HashLayer{Layer: l.Layer, Qualifier: strings.TrimSuffix(l.Qualifier, "/"), SHA256: digests[i], Mode: l.Mode},
			Rules:     []CompiledRule{},
		}
		if l.Doc.Time != nil {
			out.Zone = l.Doc.Time.Zone
		}

		for n, list := range ruleLists(l.Doc) {
			for _, r := range list {
				rule, err := compileRule(e, l, r.ID, r.Relaxes, r.When, r.Then)
				if err != nil {
					return err
				}

				rule.Reason, rule.Mode, rule.Final, rule.RelaxableBy, rule.Unattended = r.Reason, cmp.Or(r.Mode, l.Mode), r.Final, r.RelaxableBy, n == 1
				rule.AgentHint, rule.Title, rule.Description = r.AgentHint, r.Title, r.Description
				out.Rules = append(out.Rules, rule)
			}
		}

		for _, x := range l.Doc.Exceptions {
			rule, err := compileRule(e, l, x.ID, x.Relaxes, x.When, x.Then)
			if err != nil {
				return err
			}

			rule.Reason, rule.Mode = x.Reason, l.Mode
			c.Exceptions = append(c.Exceptions, CompiledException{
				CompiledRule: rule, Layer: i, RelaxesLayer: x.RelaxesLayer, GrantedAt: x.GrantedAt, Expires: x.Expires, Zone: out.Zone,
			})
		}

		c.Layers = append(c.Layers, out)
	}

	for n := range e.defaults {
		servers := map[string]CompiledServer{}

		for name, s := range e.registry[n] {
			values := map[string]CompiledEntry{}
			for key, v := range s.values {
				values[key] = CompiledEntry{Then: resolved(v.then), Layer: v.layer, Qualifier: strings.TrimSuffix(v.qualifier, "/")}
			}

			servers[name] = CompiledServer{Identity: s.identity, Values: values}
		}

		c.Defaults = append(c.Defaults, e.defaults[n].interactive)
		c.UnattendedDefaults = append(c.UnattendedDefaults, e.defaults[n].unattended)
		c.MCP = append(c.MCP, servers)
	}

	return nil
}

// orEmpty returns s, or an empty list for nil.
func orEmpty[S ~[]E, E any](s S) S {
	if s == nil {
		return S{}
	}

	return s
}

// compileRule resolves what a rule and an exception share.
func compileRule(e *Effective, l EffectiveLayer, id, relaxes string, w When, t Then) (CompiledRule, error) {
	when, err := normalWhen(w)
	if err != nil {
		return CompiledRule{}, err
	}

	rule := CompiledRule{ID: l.Qualifier + id, When: when, Then: resolved(t), Relaxes: relaxes, Conditions: leaves(reflect.ValueOf(w)), Index: indexOf(w)}

	// relaxes names the rule with that id in the nearest layer above (A.3).
	for _, above := range slices.Backward(e.Layers) {
		lists := ruleLists(above.Doc)
		if rank(above.Layer) < rank(l.Layer) && slices.ContainsFunc(slices.Concat(lists[0], lists[1]), func(r Rule) bool { return r.ID == relaxes }) {
			rule.Relaxes = above.Qualifier + relaxes

			break
		}
	}

	return rule, nil
}

// validRegex validates the RE2 source without building an executable program (C.6).
// Check the byte bound before parsing; counted repeats stay in syntax form until use.
func validRegex(pattern string) bool {
	if len(pattern) > maxPatternBytes {
		return false
	}

	_, err := resyntax.Parse(pattern, resyntax.Perl)

	return err == nil
}

// normalWhen is the normal form of a when block (C.6): the matchers that are set, every
// one-or-more value as a list, the keys in order. Its regular expressions are validated.
func normalWhen(w When) (json.RawMessage, error) {
	patterns := []string{w.CommandRegex}
	if w.MCP != nil {
		for _, p := range w.MCP.ArgMatches {
			patterns = append(patterns, p)
		}
	}

	if !slices.ContainsFunc(patterns, func(p string) bool { return !validRegex(p) }) {
		if text, err := json.Marshal(setMembers(reflect.ValueOf(w))); err == nil {
			return text, nil
		}
	}

	return nil, notCompiled("a when block has no normal form: a regular expression is not RE2")
}

// setMembers returns the members of a matcher object that are set, by key, with those of mcp,
// session and time in the same form.
func setMembers(v reflect.Value) map[string]any {
	m := map[string]any{}

	for i := range v.NumField() {
		f := v.Field(i)
		if f.IsZero() {
			continue
		}

		value := f.Interface()

		switch x := value.(type) {
		case *SecretsInArgs:
			if value = orEmpty(x.Patterns); x.Any {
				value = "any"
			}
		case *MCPMatcher, *SessionMatcher, *TimeMatcher:
			value = setMembers(f.Elem())
		}

		m[v.Type().Field(i).Tag.Get("json")] = value
	}

	return m
}

// resolved is the resolved form of a then.
func resolved(t Then) CompiledThen {
	out := CompiledThen{Decision: t.Decision, Strictness: strictness(t), Route: route(t), SkipNativePrompt: t.SkipNativePrompt}
	if t.Ask != (AskOptions{}) {
		out.Ask = &t.Ask
	}

	return out
}

// then reads a resolved then. Only the decision words are accepted: a file never adds a
// fourth outcome. Strictness and route are computed again and not read.
func (t CompiledThen) then() (Then, error) {
	out := Then{Decision: t.Decision, SkipNativePrompt: t.SkipNativePrompt}
	if t.Ask != nil {
		out.Ask = *t.Ask
	}

	if t.Decision != DecisionAuto && t.Decision != DecisionAsk && t.Decision != DecisionBlocked {
		return Then{}, notCompiled("a decision is not auto, ask or blocked")
	}

	return out, nil
}

// rule reads a resolved rule of the layer with the given qualifier, for a verified policy
// without its when block.
func (r *CompiledRule) rule(qualifier string, verified bool) (Rule, error) {
	id, ok := strings.CutPrefix(r.ID, qualifier+"/")
	then, err := r.Then.then()
	out := Rule{
		ID: id, Title: r.Title, Description: r.Description, Then: then, Reason: r.Reason, AgentHint: r.AgentHint, Mode: r.Mode,
		Final: r.Final, RelaxableBy: r.RelaxableBy,
		Relaxes: r.Relaxes[strings.LastIndexByte(r.Relaxes, '/')+1:],
	}

	if !ok || id == "" || err != nil || !validMode(r.Mode) || len(r.When) == 0 || !verified && strict(r.When, &out.When) != nil {
		return Rule{}, notCompiled("a rule is not in resolved form")
	}

	return out, nil
}

// Encode returns the JSON text of the compiled policy. Equal policies give equal bytes. A text
// larger than Decode reads is refused.
func (c *Compiled) Encode() ([]byte, error) {
	if c == nil || c.effective == nil {
		return nil, notCompiled("nothing to encode")
	}

	out, err := json.Marshal(c)
	if err != nil {
		return nil, notCompiled("the policy does not encode")
	}

	if out = append(out, '\n'); len(out) > maxCompiledBytes {
		return nil, notCompiled("the encoded policy is larger than Decode reads")
	}

	return out, nil
}

// Decode reads an encoded compiled policy. It refuses (fail closed) whatever is not one
// document of this schema with known members; layers that are known, in order (the user
// document and the user exceptions file are two layers of one qualifier); rule ids used
// once; known modes, decision words (rules, exceptions, defaults, registry) and layers
// (relaxable_by, classify, registry). It computes the derived members again. The
// result evaluates after Bind. The file holds no engine numbers (C.6), so policy_hash is
// checked by CheckHash with those of the binary. Decode does not prove that the file was
// written from the documents its layers name: a writer of the file can change a rule, its
// mode and the hash input together. That integrity, and whether the file belongs to the
// policy of the device (inputs_digest), is decided by the cache (G1B).
func Decode(data []byte) (*Compiled, error) { return decodeCompiled(data, false) }

// DecodeVerified is Decode for the bytes of an Encode that Decode accepted, which the caller
// has compared with the digest recorded then. The digest proves the derived members and the
// when blocks: the first are taken from the file, and the second stay text until the index
// gives their rule or exception as a candidate. Evaluate gives the blocked record of a policy
// that is not bound when it cannot read the block of a candidate. The checks of the document,
// its layers, ids, modes and decision words are those of Decode.
func DecodeVerified(data []byte) (*Compiled, error) { return decodeCompiled(data, true) }

func decodeCompiled(data []byte, verified bool) (*Compiled, error) {
	c := &Compiled{verified: verified}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	dec.UseNumber()

	if len(data) > maxCompiledBytes || dec.Decode(c) != nil {
		return nil, notCompiled("the text is not a compiled policy")
	}

	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, notCompiled("the text is not one document")
	}

	byRank := func(a, b CompiledLayer) int { return cmp.Compare(rank(a.Layer), rank(b.Layer)) }
	if c.Schema != compiledSchema || !isDigest(c.PolicyHash) || !validMode(c.PolicyMode) || c.TopLayer != "" && !c.TopLayer.valid() ||
		len(c.Defaults) != ranks+1 || len(c.UnattendedDefaults) != ranks+1 || len(c.MCP) != ranks+1 || !slices.IsSortedFunc(c.Layers, byRank) {
		return nil, notCompiled("the document is not " + compiledSchema)
	}

	e := &Effective{
		Top: c.TopLayer, Mode: c.PolicyMode, Scopes: c.Scopes, Hosts: c.HostSets, Freezes: c.Time.Freezes, Windows: c.Time.Windows,
		Secrets: c.Secrets, AllowClassifyDowngrade: c.AllowClassifyDowngrade, ClassifyScope: c.ClassifyScope,
		Settings: EffectiveSettings(c.Settings), Native: EffectiveNative(c.Native),
	}
	for _, x := range c.Classify {
		e.Classify = append(e.Classify, LayerClassify(x))
	}

	if err := c.checkFile(); err != nil {
		return nil, err
	}

	digests := make([]string, len(c.Layers))

	for i, l := range c.Layers {
		doc := &Document{Layer: l.Layer}
		if l.Zone != "" {
			doc.Time = &Time{Zone: l.Zone}
		}

		for n := range l.Rules {
			r := &l.Rules[n]

			rule, err := r.rule(l.Qualifier, verified)
			if err != nil {
				return nil, err
			}

			if !r.Unattended {
				if doc.Rules == nil {
					doc.Rules = make([]Rule, 0, len(l.Rules)) // a Rule is large, and growing copies them all
				}

				doc.Rules = append(doc.Rules, rule)
			} else {
				doc.Unattended = cmp.Or(doc.Unattended, &Unattended{})
				doc.Unattended.Rules = append(doc.Unattended.Rules, rule)
			}
		}

		digests[i] = l.SHA256
		e.Layers = append(e.Layers, EffectiveLayer{Layer: l.Layer, Qualifier: l.Qualifier + "/", Mode: l.Mode, Doc: doc})
	}

	for _, x := range c.Exceptions {
		if x.Layer < 0 || x.Layer >= len(e.Layers) {
			return nil, notCompiled("an exception has no layer")
		}

		r, err := x.rule(c.Layers[x.Layer].Qualifier, verified)
		if err != nil {
			return nil, err
		}

		doc := e.Layers[x.Layer].Doc
		doc.Exceptions = append(doc.Exceptions, Exception{
			ID: r.ID, Relaxes: r.Relaxes, RelaxesLayer: x.RelaxesLayer, When: r.When, Then: r.Then, Reason: r.Reason, GrantedAt: x.GrantedAt, Expires: x.Expires,
		})
	}

	for n := range e.defaults {
		e.defaults[n] = table{interactive: c.Defaults[n], unattended: c.UnattendedDefaults[n]}
		e.registry[n] = map[string]server{}

		for name, s := range c.MCP[n] {
			values := map[string]entry{}

			for key, v := range s.Values {
				then, err := v.Then.then()
				if err != nil {
					return nil, err
				}

				values[key] = entry{then: then, layer: v.Layer, qualifier: v.Qualifier + "/"}
			}

			e.registry[n][name] = server{identity: s.Identity, values: values}
		}
	}

	if !verified {
		if err := c.fill(e, digests); err != nil {
			return nil, err
		}
	}

	c.effective = e
	c.index = newIndex(c)

	return c, nil
}

// checkFile checks the members of a file that Decode does not compute again.
func (c *Compiled) checkFile() error {
	ids := map[string]bool{}

	for _, l := range c.Layers {
		if rank(l.Layer) < 0 || !validMode(l.Mode) {
			return notCompiled("a layer is not known")
		}

		for _, r := range l.Rules {
			if ids[r.ID] || slices.ContainsFunc(r.RelaxableBy, func(by Layer) bool { return rank(by) < 1 }) {
				return notCompiled("a rule id is used twice or a rule is relaxable by an unknown layer")
			}

			ids[r.ID] = true
		}
	}

	if slices.ContainsFunc(c.Classify, func(x compiledClassify) bool { return rank(x.Layer) < 1 }) {
		return notCompiled("a classify entry has an unknown layer")
	}

	for _, servers := range c.MCP {
		for _, s := range servers {
			for _, v := range s.Values {
				if rank(v.Layer) < 0 {
					return notCompiled("a registry entry has an unknown layer")
				}
			}
		}
	}

	for _, list := range [][]map[string]Decision{c.Defaults, c.UnattendedDefaults} {
		for _, table := range list {
			for _, d := range table {
				if _, err := (CompiledThen{Decision: d}).then(); err != nil {
					return err
				}
			}
		}
	}

	return nil
}

// CheckHash reports whether policy_hash is Hash of the engine numbers of the binary and the
// layers of the policy (their layer, qualifier, digest and mode). A file compiled with other
// binary data, or one whose hash or hash input was changed alone, fails it. A caller that
// refuses such a file never writes into a record (FR-3.8) a policy_hash that the layers of
// the file and the binary do not give. The cache of G1B does not call it yet.
func (c *Compiled) CheckHash(engine Engine) error {
	if c == nil {
		return notCompiled("no compiled policy")
	}

	var hashed []HashLayer

	for _, l := range c.Layers {
		if l.Layer != LayerBuiltin { // the built-in rules are covered by their engine number
			hashed = append(hashed, l.HashLayer)
		}
	}

	if hash, err := Hash(engine, hashed); err != nil || hash != c.PolicyHash {
		return notCompiled("policy_hash is not the hash of the engine and the layers")
	}

	return nil
}

// Bind compiles the matchers of a compiled policy for a device (NewPolicy). It does the I/O
// that the evaluation must not do. The regular expressions and path globs of a rule are
// compiled when the rule is evaluated.
func (c *Compiled) Bind(device Sets) error {
	if c == nil || c.effective == nil {
		return notCompiled("the policy was not compiled or decoded")
	}

	device.shared = &sharedSets{} // NewPolicy makes one matcher per layer, all of the same sets

	p, err := NewPolicy(c.effective, device)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrCompiled, err)
	}

	p.Hash, p.BundleVersion, p.Notes = c.PolicyHash, c.BundleVersion, map[string][]string{}
	for _, n := range c.Notes {
		p.Notes[n.RuleID] = append(p.Notes[n.RuleID], n.Note)
	}

	c.policy = p

	return nil
}
