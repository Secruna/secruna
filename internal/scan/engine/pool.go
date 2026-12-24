// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/mcpid"
	"github.com/secruna/secruna/pkg/schema"
)

// workPool has no queued file buffers. Scan owns two pools: unit workers
// may wait for the shared parser workers, never for their own pool (§1.2).
type workPool struct {
	jobs chan func()
	wg   sync.WaitGroup
}

func newPool() *workPool {
	p := &workPool{jobs: make(chan func())}
	for range min(runtime.GOMAXPROCS(0), 8) {
		p.wg.Go(func() {
			for job := range p.jobs {
				job()
			}
		})
	}
	return p
}

func (p *workPool) close() {
	close(p.jobs)
	p.wg.Wait()
}

// run gives every input a private output slot and reports the first error
// in input order. It joins all submitted work, including on cancellation.
func (p *workPool) run(ctx context.Context, count int, f func(int) error) error {
	var wg sync.WaitGroup
	errs := make([]error, count)
	for i := range count {
		wg.Add(1)
		p.jobs <- func() {
			defer wg.Done()
			errs[i] = workerCall(ctx, func() error { return f(i) })
		}
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

func workerCall(ctx context.Context, f func() error) (err error) {
	defer func() {
		if recover() != nil {
			err = errors.New("engine: worker failed")
		}
	}()
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("engine: %w", err)
	}
	return f()
}

func parallelUnits(ctx context.Context, units []discover.Unit, opts Options, user *model.Index, unparsed []rules.UnparsedFile, parsers *workPool, res *Result, kinds map[string]bool) error {
	slices.SortFunc(units, func(a, b discover.Unit) int { return strings.Compare(a.ID, b.ID) })
	results := make([]Result, len(units))
	p := newPool()
	defer p.close()
	if err := p.run(ctx, len(units), func(i int) error {
		r := &results[i]
		r.Complete = true
		ks := map[string]bool{}
		err := scanUnit(ctx, units[i], opts, user, unparsed, r, ks, parsers)
		r.Kinds = sortedKinds(ks)
		return err
	}); err != nil {
		return err
	}
	for _, r := range results {
		res.Units = append(res.Units, r.Units...)
		res.Findings = append(res.Findings, r.Findings...)
		res.Diagnostics = append(res.Diagnostics, r.Diagnostics...)
		res.NotAssessed = append(res.NotAssessed, r.NotAssessed...)
		res.Nodes = append(res.Nodes, r.Nodes...)
		res.ConfigFiles = append(res.ConfigFiles, r.ConfigFiles...)
		if !r.Complete && res.Complete {
			res.Complete, res.IncompleteReason = false, r.IncompleteReason
		}
		for _, k := range r.Kinds {
			kinds[k] = true
		}
	}
	return nil
}

// The producer phases of one candidate, in the order in which their nodes
// enter the unit model.
const (
	phaseFile = iota
	phasePermissions
	phaseMCP
	phaseHooks
	phaseDocs
	phaseEnv
	phaseTrust
	phaseWorkflow
	phaseCount
)

// candidateModel is what the producers made of one candidate, by phase.
type candidateModel [phaseCount]parse.Produced

// candidateModels retains only model nodes, diagnostics and unparsed facts;
// none of them can reference a parse tree (§11.2). The settings document
// stays in its node as a model value, because rules query it.
// The §3.2 wall-time limit is per file, starting when a worker admits it;
// queueing and other candidates do not consume that file's parse budget.
func candidateModels(ctx context.Context, p *workPool, ui parse.UnitInput, files []walked, ids mcpid.Context, trust parse.TrustEnv, read func(string, int64) ([]byte, error)) ([]candidateModel, error) {
	out := make([]candidateModel, len(ui.Files))
	// A hook of a Claude Code settings file is also read by Copilot when the
	// repository has a Copilot configuration. That is the only fact about
	// other files ModelHooks uses, and it reads the path alone: an entry
	// without a format defines no hook and is not parsed.
	var copilot []parse.FileInput
	if i := slices.IndexFunc(ui.Files, func(f parse.FileInput) bool { return strings.HasPrefix(f.Path, ".github/copilot/") }); i >= 0 {
		copilot = []parse.FileInput{{Path: ui.Files[i].Path}}
	}
	err := p.run(ctx, len(ui.Files), func(i int) error {
		pctx, cancel := parse.WithParseBudget(ctx)
		defer cancel()
		one, fi := ui, ui.Files[i]
		one.Files = []parse.FileInput{fi}
		var m candidateModel
		m[phaseFile] = parse.ModelUnit(pctx, one)
		for _, n := range m[phaseFile].Nodes {
			if n.Kind == parse.KindSettings && slices.Contains(files[i].row.Nodes, parse.KindPermissionRule) {
				doc, _ := n.Root().Get("doc")
				m[phasePermissions].Nodes = append(m[phasePermissions].Nodes, parse.ModelPermissions(one, fi, doc)...)
			}
		}
		if fi.Parsed && slices.Contains(files[i].row.Nodes, parse.KindMCPServer) {
			m[phaseMCP] = parse.ModelMCPServers(pctx, one, fi, ids)
		}
		hooks := one
		hooks.Files = append([]parse.FileInput{fi}, copilot...)
		m[phaseHooks] = parse.ModelHooks(pctx, hooks)
		m[phaseDocs] = parse.ModelDocs(pctx, one)
		m[phaseEnv] = parse.ModelEnv(pctx, one)
		// These producers iterate independently over files; trust probes come
		// from entries in each file, not from an additional unit-level node.
		// TestPoolMatchesSerialProducers checks their whole-unit equivalence.
		m[phaseTrust] = parse.ModelTrust(pctx, one, trust)
		if fi.Parsed && slices.Contains(files[i].row.Nodes, parse.KindWorkflow) {
			m[phaseWorkflow] = parse.ModelWorkflowSteps(pctx, one, fi, parse.StepInput{GHA: files[i].gha, ReadFile: read})
		}
		out[i] = m
		return nil
	})
	return out, err
}

// unitHeaders builds aggregate unit/client facts without parsing settings
// again. managed_disable_present is the sole client fact derived from the
// settings documents: true wins over Unknown, which wins over false.
// Other header facts use file metadata, which remains intact. The full
// serial-model comparison in TestPoolMatchesSerialProducers guards this
// assumption when producers gain fields. No parser runs with Settings=false.
func unitHeaders(ctx context.Context, ui parse.UnitInput, candidates []candidateModel) []model.Node {
	ui.Files = slices.Clone(ui.Files)
	for i := range ui.Files {
		ui.Files[i].Settings, ui.Files[i].Data = false, nil
	}
	nodes := parse.ModelUnit(ctx, ui).Nodes
	nodes = slices.DeleteFunc(nodes, func(n model.Node) bool { return n.Kind != parse.KindUnit && n.Kind != parse.KindClient })
	for _, c := range candidates {
		for _, n := range c[phaseFile].Nodes {
			if n.Kind != parse.KindClient {
				continue
			}
			v, _ := n.Root().Get("managed_disable_present")
			for i := range nodes {
				if nodes[i].Kind != parse.KindClient || nodes[i].Client != n.Client {
					continue
				}
				for j, field := range nodes[i].Fields {
					if field.Key == "managed_disable_present" {
						old, _ := field.Value.Bool()
						yes, _ := v.Bool()
						if !old && (yes || v.Kind() == model.KindUnknown) {
							nodes[i].Fields[j].Value = v
						}
					}
				}
			}
		}
	}
	return nodes
}

func sortResult(r *Result) {
	slices.SortFunc(r.Units, func(a, b UnitResult) int { return strings.Compare(a.ID, b.ID) })
	severities := []string{"critical", "high", "medium", "low", "info"}
	slices.SortFunc(r.Findings, func(a, b schema.Finding) int {
		return cmp.Or(cmp.Compare(slices.Index(severities, a.Severity), slices.Index(severities, b.Severity)),
			strings.Compare(a.Unit, b.Unit), strings.Compare(a.Location.Path, b.Location.Path),
			cmp.Compare(a.Location.StartLine, b.Location.StartLine), strings.Compare(a.RuleID, b.RuleID),
			strings.Compare(a.Fingerprint, b.Fingerprint), strings.Compare(a.ID, b.ID))
	})
	slices.SortFunc(r.Diagnostics, func(a, b schema.Diagnostic) int {
		return cmp.Or(strings.Compare(a.Unit, b.Unit), strings.Compare(a.Path, b.Path), cmp.Compare(a.Line, b.Line),
			strings.Compare(a.Code, b.Code), cmp.Compare(a.Column, b.Column), strings.Compare(a.Class, b.Class),
			strings.Compare(a.Key, b.Key), strings.Compare(a.RuleID, b.RuleID), strings.Compare(a.Message, b.Message))
	})
	slices.SortFunc(r.NotAssessed, func(a, b schema.NotAssessed) int {
		return cmp.Or(strings.Compare(a.RuleID, b.RuleID), strings.Compare(a.ASI, b.ASI), strings.Compare(a.Unit, b.Unit),
			strings.Compare(a.Path, b.Path), strings.Compare(a.Reason, b.Reason), strings.Compare(a.Detail, b.Detail))
	})
}
