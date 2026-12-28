// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/secruna/secruna/internal/scan/model"
)

// DetectTimeout is the deadline of one Detect call on one unit
// (scan-engine §4.8).
const DetectTimeout = 2 * time.Second

// DiagDetectorError is the diagnostic of a detector that timed out, failed
// or panicked; its rule is not_assessed in the unit with the same reason.
const DiagDetectorError = "detector_error"

// Detector implements the match logic of the rules whose match block is
// `detector: <Name()>` (scan-engine §4.8). Detectors live in detect_*.go
// files and are registered in a static table (registry.go); there are no
// plug-ins. Detect must be a pure function of its input: no clock, random
// numbers, environment, file system, network or goroutines, no iteration
// over a map without sorting the keys, and hits sorted with CompareHits.
type Detector interface {
	// Name is the value used in rule files, for example "gha_untrusted_checkout".
	Name() string
	// Version increases whenever the detector's output can change for the same input.
	Version() int
	// Kinds lists the model node kinds the detector reads; used for not-assessed propagation.
	Kinds() []string
	// CheckParams validates the rule's params at load time (unknown keys are errors).
	CheckParams(params map[string]any, lists DataLists) error
	// Detect runs on one unit. It must be a pure function of its input.
	Detect(ctx context.Context, in DetectInput) (DetectOutput, error)
}

// RuleRef names the calling rule.
type RuleRef struct {
	ID      string
	Version int
}

// DataLists are the embedded data lists by name (scan-engine §4.11),
// read-only: Get returns a copy. The zero DataLists has no list.
type DataLists struct{ lists map[string][]string }

// NewDataLists copies lists.
func NewDataLists(lists map[string][]string) DataLists {
	out := DataLists{lists: map[string][]string{}}
	for name, items := range lists {
		out.lists[name] = slices.Clone(items)
	}
	return out
}

// Names returns the list names in lexical order.
func (l DataLists) Names() []string { return slices.Sorted(maps.Keys(l.lists)) }

// Get returns a copy of the named list; ok is false for an unknown name.
func (l DataLists) Get(name string) (items []string, ok bool) {
	items, ok = l.lists[name]
	return slices.Clone(items), ok
}

// DetectInput is everything a detector may read (scan-engine §4.8). The
// runner copies each index and its mutable node slices for every call.
// Params is decoded afresh; Config and Facts are immutable values; nothing here reaches the file
// system, the clock or the environment.
type DetectInput struct {
	UserNodes *model.Index // read-only user MCP index; nil means user scope was not scanned
	Workspace string       // repository root for matching Claude projects entries
	Rule      RuleRef
	Unit      string         // id of the unit
	Nodes     *model.Index   // nodes by kind in model order; no file access
	Params    map[string]any // validated at load
	Lists     DataLists
	Config    model.Value // effective allow-lists and gha settings (Unknown when not provided)
	Facts     model.Value // os, environment, mode, scope, client versions; no clock
	Feed      *Feed       // the selected feed, read-only; nil unless the rule requires inputs: [feed]
	Lock      *Lock       // the unit's secruna.lock, read-only; nil unless the rule requires inputs: [lock]
	// ConfigChanged are the --config-changed paths (scan-engine §4.12): scan
	// configuration files that differ between the base and the head commit.
	ConfigChanged []string
}

// Location is a primary or related location of a hit: the unit-relative path
// of the file, the 1-based start line (0: none) and the JSON pointer.
type Location struct {
	Path    string
	Line    int
	Pointer string
}

// DetectHit is one finding of a detector (Hit of scan-engine §4.8; the
// name Hit is taken by the declarative evaluator).
type DetectHit struct {
	Subject    int // position in Nodes followed by UserNodes, each in model order
	Location   Location
	Related    []Location             // at most MaxRelated, in CompareLocations order
	Evidence   map[string]model.Value // keys referenced by report.evidence `from: detector`
	Confidence string                 // "" = rule default; may only lower
}

// Unassessed is an input the detector could not judge.
type Unassessed struct {
	Path   string
	Reason string
	Detail string
}

// DetectOutput is the result of Detect.
type DetectOutput struct {
	Hits       []DetectHit
	Unassessed []Unassessed
}

// CompareHits orders hits by location path, start line, pointer and
// evidence JSON, the order a detector's output must have.
func CompareHits(a, b DetectHit) int {
	return cmp.Or(
		CompareLocations(a.Location, b.Location),
		bytes.Compare(evidenceJSON(a.Evidence), evidenceJSON(b.Evidence)),
	)
}

// CompareLocations orders locations by path, start line and pointer, the
// source order that the related locations of a hit must have.
func CompareLocations(a, b Location) int {
	return cmp.Or(
		strings.Compare(a.Path, b.Path),
		cmp.Compare(a.Line, b.Line),
		strings.Compare(a.Pointer, b.Pointer),
	)
}

// evidenceJSON is the evidence as JSON with sorted keys; nil if it cannot be
// encoded, which model values always can.
func evidenceJSON(e map[string]model.Value) []byte {
	b, err := json.Marshal(e)
	if err != nil {
		return nil
	}
	return b
}

// DetectUnit is one unit as the detector runner sees it.
type DetectUnit struct {
	UserNodes *model.Index
	Workspace string
	ID        string
	Nodes     *model.Index
	Unparsed  []UnparsedFile
	Config    model.Value
	Facts     model.Value
	Feed      *Feed
	Lock      *Lock
	// ConfigChanged are the --config-changed paths of a repository unit.
	ConfigChanged []string
}

// Diagnostic is a run diagnostic about a rule in a unit; it carries no
// detector message or input content (SEC-4).
type Diagnostic struct {
	Code string
	Rule string
	Unit string
}

// DetectorHit is one hit of one detector rule in one unit.
type DetectorHit struct {
	Rule string
	Unit string
	DetectHit
}

// DetectorOutput is the result of the detector rules in one unit, in rule-id
// order; hits of one rule in CompareHits order, their related locations in
// CompareLocations order, records by path.
type DetectorOutput struct {
	Hits        []DetectorHit
	NotAssessed []Record
	Diagnostics []Diagnostic
}

// DetectorRunner runs the detector rules of a validated rule set.
type DetectorRunner struct {
	Detectors Detectors
	Lists     DataLists
	// Timeout is the deadline of one Detect call; 0 is DetectTimeout.
	Timeout time.Duration
	// After is the clock of the deadline; nil uses only the context deadline.
	// Tests inject a fake.
	After func(time.Duration) <-chan time.Time
}

var (
	errDetectorPanic   = errors.New("rules: detector panicked")
	errDetectorTimeout = errors.New("rules: detector exceeded its deadline")
	errDetectorHung    = errors.New("rules: too many calls of the detector have not returned")
	errDetectorOutput  = errors.New("rules: detector output breaks the contract")
)

// MaxRelated is the most related locations one hit may carry (scan-engine
// §4.8).
const MaxRelated = 10

const (
	// maxEvidenceBytes bounds the evidence JSON kept from one Detect call;
	// MaxContexts bounds its hits.
	maxEvidenceBytes = 8 << 20
	// maxAbandoned is the number of calls of one detector that may still run
	// after their deadline; Go cannot stop them.
	maxAbandoned = 4
)

// validHits checks the §4.8 contract of a detector's hits: the subject is a
// position in Nodes followed by UserNodes (subjects in all), at most
// MaxRelated related locations, and a confidence that is empty or a known
// level no higher than the rule's default. An unknown rule default admits
// only the empty confidence.
func validHits(hits []DetectHit, subjects int, ruleConfidence string) bool {
	rank := func(c string) int { return slices.Index([]string{"low", "medium", "high"}, c) }
	for _, h := range hits {
		if h.Subject < 0 || h.Subject >= subjects || len(h.Related) > MaxRelated {
			return false
		}
		if h.Confidence != "" && (rank(h.Confidence) < 0 || rank(h.Confidence) > rank(ruleConfidence)) {
			return false
		}
	}
	return true
}

// limitHits returns the hits, which are in CompareHits order, up to the
// first that exceeds MaxContexts hits or maxEvidenceBytes of evidence JSON;
// limited reports that some were cut.
func limitHits(hits []DetectHit) (kept []DetectHit, limited bool) {
	size := 0
	for i, h := range hits {
		size += len(evidenceJSON(h.Evidence))
		if i >= MaxContexts || size > maxEvidenceBytes {
			return hits[:i], true
		}
	}
	return hits, false
}

// indexLen is the number of nodes of ix; 0 for nil.
func indexLen(ix *model.Index) int {
	if ix == nil {
		return 0
	}
	return len(ix.Nodes())
}

// RunUnit runs every detector rule of plans over u, one after another in
// rule-id order; plans without a detector are not its business. A timeout,
// an error, a panic or output that fails validHits is DiagDetectorError and a not_assessed
// record for that rule and unit, its output is dropped, and the next rule
// runs; the same holds for a detector with maxAbandoned hung calls, which is
// not called. Hits beyond limitHits are dropped and the rule is also
// rule_limit_exceeded. A cancelled context makes the rules not yet run
// rule_skipped. A file of a kind the detector reads that failed to parse is
// input_unparsed beside the hits.
func (x DetectorRunner) RunUnit(ctx context.Context, plans []*Plan, u DetectUnit) DetectorOutput {
	var out DetectorOutput
	sorted := slices.Clone(plans)
	slices.SortStableFunc(sorted, func(a, b *Plan) int { return strings.Compare(a.Rule.ID, b.Rule.ID) })
	for _, p := range sorted {
		if p == nil || p.Rule.Match.Detector == "" {
			continue
		}
		id := p.Rule.ID
		skipped := Record{Rule: id, Unit: u.ID, Reason: reasonUnsupported}
		d, ok := x.Detectors.Lookup(p.Rule.Match.Detector)
		if !ok || ctx.Err() != nil {
			out.NotAssessed = append(out.NotAssessed, skipped)
			continue
		}
		in := DetectInput{
			Rule: RuleRef{ID: id, Version: p.Rule.Version}, Unit: u.ID, Nodes: copyDetectorIndex(u.Nodes),
			UserNodes: copyDetectorIndex(u.UserNodes), Workspace: u.Workspace,
			Params: map[string]any{}, Lists: x.Lists, Config: u.Config, Facts: u.Facts,
			ConfigChanged: slices.Clone(u.ConfigChanged),
		}
		if u.Nodes == nil {
			in.Nodes = model.NewIndex()
		}
		if p.Rule.Requires != nil && slices.Contains(p.Rule.Requires.Inputs, "feed") {
			in.Feed = u.Feed
		}
		if p.Rule.Requires != nil && slices.Contains(p.Rule.Requires.Inputs, "lock") {
			in.Lock = u.Lock
		}
		res, err := x.detect(ctx, d, p.Rule.Match.Params, in)
		switch {
		case err != nil && ctx.Err() != nil:
			out.NotAssessed = append(out.NotAssessed, skipped)
			continue
		case err == nil && !validHits(res.Hits, indexLen(u.Nodes)+indexLen(u.UserNodes), p.Rule.Confidence):
			err = errDetectorOutput
		}
		if err != nil {
			out.Diagnostics = append(out.Diagnostics, Diagnostic{Code: DiagDetectorError, Rule: id, Unit: u.ID})
			out.NotAssessed = append(out.NotAssessed, Record{Rule: id, Unit: u.ID, Reason: DiagDetectorError})
			continue
		}
		slices.SortStableFunc(res.Hits, CompareHits)
		hits, limited := limitHits(res.Hits)
		for _, h := range hits {
			h.Related = slices.Clone(h.Related)
			slices.SortStableFunc(h.Related, CompareLocations)
			out.Hits = append(out.Hits, DetectorHit{Rule: id, Unit: u.ID, DetectHit: h})
		}
		var nas []NotAssessed
		if limited {
			nas = append(nas, NotAssessed{Reason: reasonLimit})
		}
		for _, f := range u.Unparsed {
			if slices.ContainsFunc(f.Kinds, func(k string) bool { return slices.Contains(d.Kinds(), k) }) {
				nas = append(nas, NotAssessed{Path: f.Path, Reason: reasonUnparsed})
			}
		}
		for _, na := range res.Unassessed {
			nas = append(nas, NotAssessed{Path: na.Path, Reason: na.Reason})
		}
		out.NotAssessed = append(out.NotAssessed, records(id, u.ID, nas)...)
	}
	return out
}

// copyDetectorIndex isolates Add and the exported mutable slices on Node.
// Values themselves expose only immutable data. Preserve nil for absent user scope.
func copyDetectorIndex(ix *model.Index) *model.Index {
	if ix == nil {
		return nil
	}
	nodes := ix.Nodes()
	for i := range nodes {
		nodes[i].Fields = slices.Clone(nodes[i].Fields)
		nodes[i].AlsoReadBy = slices.Clone(nodes[i].AlsoReadBy)
	}
	return model.NewIndex(nodes...)
}

// detect decodes the rule's params afresh and calls d.Detect under the
// deadline, recovering a panic. A detector that does not return in time is
// abandoned: its goroutine ends when it returns, and its output is dropped.
// While maxAbandoned calls of one detector are abandoned, it is not called.
func (x DetectorRunner) detect(ctx context.Context, d Detector, params Raw, in DetectInput) (DetectOutput, error) {
	if len(bytes.TrimSpace(params)) > 0 {
		if err := json.Unmarshal(params, &in.Params); err != nil {
			return DetectOutput{}, err
		}
	}
	abandoned := x.Detectors.abandoned[d.Name()]
	if abandoned.Load() >= maxAbandoned {
		return DetectOutput{}, errDetectorHung
	}
	timeout := cmp.Or(x.Timeout, DetectTimeout)
	var fired <-chan time.Time
	if x.After != nil {
		fired = x.After(timeout)
	}
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	type result struct {
		out DetectOutput
		err error
	}
	done := make(chan result, 1)
	// settled is set by whichever comes first, the call returning or the
	// runner giving up; the second takes the call off the abandoned count.
	var settled atomic.Bool
	go func() {
		defer func() {
			if recover() != nil {
				done <- result{err: errDetectorPanic}
			}
			if settled.Swap(true) {
				abandoned.Add(-1)
			}
		}()
		out, err := d.Detect(dctx, in)
		done <- result{out, err}
	}()
	select {
	case r := <-done:
		if r.err == nil && dctx.Err() != nil {
			r.err = errDetectorTimeout
		}
		return r.out, r.err
	case <-dctx.Done():
	case <-fired:
	}
	abandoned.Add(1)
	if settled.Swap(true) { // it returned at the deadline
		abandoned.Add(-1)
	}
	return DetectOutput{}, errDetectorTimeout
}

func (p *Plan) evaluateDetector(ctx context.Context, u Unit, env Env) PlanResult {
	id := u.ID
	if id == "" && len(u.Nodes) > 0 {
		id = u.Nodes[0].Unit
	}
	du := DetectUnit{
		ID: id, Nodes: model.NewIndex(u.Nodes...), UserNodes: u.UserNodes, Workspace: u.Workspace,
		Unparsed: slices.Concat(u.Unparsed, u.UserUnparsed), Config: env.Config, Facts: env.Scan, Feed: u.Feed,
		Lock: u.Lock, ConfigChanged: u.ConfigChanged,
	}
	x := DetectorRunner{Detectors: BuiltinDetectors(), Lists: BuiltinLists()}
	r := x.RunUnit(ctx, []*Plan{p}, du)
	out := PlanResult{Diagnostics: r.Diagnostics}
	// h.Subject counts in the order of the index the detector was given.
	nodes := du.Nodes.Nodes()
	if u.UserNodes != nil {
		nodes = append(nodes, u.UserNodes.Nodes()...)
	}
	for _, h := range r.Hits {
		if h.Subject < 0 || h.Subject >= len(nodes) {
			out.NotAssessed = append(out.NotAssessed, NotAssessed{Reason: DiagDetectorError})
			continue
		}
		n := nodes[h.Subject]
		n.Unit = id
		hit := h.DetectHit
		out.Hits = append(out.Hits, PlanHit{Hit: Hit{Node: n, Value: n.Root(), Detector: &hit}, Index: h.Subject})
	}
	for _, na := range r.NotAssessed {
		out.NotAssessed = append(out.NotAssessed, NotAssessed{Path: na.Path, Reason: na.Reason})
	}
	return out
}
