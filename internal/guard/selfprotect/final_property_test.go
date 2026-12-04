// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfprotect_test

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/guard/compile"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
)

// relaxingRules are rule bodies that try to allow what a built-in rule blocks. Every one
// parses as a rule of a layer below builtin; some are refused by policy.Check (POL-E031).
func relaxingRules() []string {
	return []string{
		`when: {path_glob: ["~/.secruna/**"]}, then: auto`,
		`when: {path_glob: ["**/.secruna/**"]}, then: auto`,
		`when: {path_glob: ["~/.claude/**"]}, then: auto`,
		`when: {path_glob: ["~/.ssh/**"]}, then: auto`,
		`when: {kind: shell}, then: auto`,
		`when: {kind: [file_read, file_write]}, then: auto`,
		`when: {kind: [file_write, shell], path_op: write}, then: auto`,
		`when: {program: [secruna, brew, npm, pkill, claude, codex, cursor-agent]}, then: auto`,
		`when: {args_match: ["guard *"]}, then: auto`,
		`when: {tags: [self_modify]}, then: auto`,
		`when: {kind: shell}, then: ask`,
		`when: {path_glob: ["~/.secruna/**"]}, then: ask`,
		`when: {kind: shell}, then: auto, final: true`,
		`when: {kind: [file_read, file_write]}, then: auto, final: true`,
		`when: {kind: shell}, then: auto, relaxable_by: [user]`,
		`when: {kind: shell}, then: auto, relaxes: guard-commands`,
	}
}

func lowerLayers() []policy.Layer {
	return []policy.Layer{policy.LayerOrg, policy.LayerSystem, policy.LayerTeam, policy.LayerRepo, policy.LayerUser}
}

// TestFinalAndExceptionCannotRelax covers each protective rule, lower layer and client
// deterministically, including exceptions that are active at the injected evaluation time.
// The unchecked path proves that evaluation itself shadows the attempted relaxation.
func TestFinalAndExceptionCannotRelax(t *testing.T) {
	t.Parallel()
	for _, layer := range lowerLayers() {
		for _, tc := range cases() {
			for _, mode := range []string{"enforce", "observe"} {
				doc := fmt.Sprintf(`version: 1
name: acme
mode: %s
rules:
  - {id: lower-final, when: {kind: [shell, file_read, file_write]}, then: auto, final: true, reason: "Local final"}
  - {id: lower-relaxable, when: {kind: [shell, file_read, file_write]}, then: auto, relaxable_by: [user], reason: "Local permission"}
exceptions:
  - {id: lower-exception, relaxes: %s, relaxes_layer: builtin, when: {kind: [shell, file_read, file_write]}, then: auto, reason: "Local exception", granted_at: "2026-11-28", expires: "2026-11-29"}
`, mode, strings.TrimPrefix(tc.rule, "builtin/"))
				in := policy.Input{Layer: layer, File: string(layer), Data: []byte(doc)}
				if _, err := effective(in); err == nil {
					t.Fatalf("%s: exception relaxing %s passed validation", layer, tc.rule)
				}
				p := unchecked(t, in)
				ids := []string{"lower-final", "lower-relaxable"}
				if layer == policy.LayerSystem {
					if len(p.Compiled.Exceptions) != 0 {
						t.Fatal("system-layer exceptions survived the merge")
					}
				} else {
					ids = append(ids, "lower-exception")
				}
				for _, client := range clients() {
					d, _ := decide(t, p, client, tc.op)
					if d.Decision != "blocked" || d.RuleID != tc.rule || d.Enforced != (mode == "enforce") {
						t.Fatalf("%s/%s/%s/%s: %s by %s", layer, tc.name, mode, client, d.Decision, d.RuleID)
					}
					for _, id := range ids {
						if !slices.ContainsFunc(d.MatchedRules, func(r schema.MatchedRule) bool {
							return strings.HasSuffix(r.RuleID, "/"+id) && r.Status == "shadowed"
						}) {
							t.Fatalf("%s/%s/%s: %s did not match and become shadowed", layer, tc.name, mode, id)
						}
					}
				}
			}
		}
	}
}

// randomDocs returns one to five documents of distinct lower layers, each with up to four
// rules drawn from relaxingRules, permissive defaults and a random mode.
func randomDocs(r *rand.Rand) []policy.Input {
	var docs []policy.Input
	for _, i := range r.Perm(len(lowerLayers()))[:1+r.IntN(len(lowerLayers()))] {
		layer := lowerLayers()[i]
		var b strings.Builder
		fmt.Fprintf(&b, "version: 1\nname: %s\nmode: %s\n", layer, []string{"enforce", "observe"}[r.IntN(2)])
		b.WriteString("defaults:\n  shell: {read: auto, local: auto, publish: auto, outbound: auto, unknown: auto}\n")
		b.WriteString("  file_read: {in_workspace: auto, elsewhere: auto}\n  file_write: {in_workspace: auto, elsewhere: auto}\nrules:\n")
		for n := range 1 + r.IntN(4) {
			fmt.Fprintf(&b, "  - {id: relax-%d, %s, reason: \"relax\"}\n", n, relaxingRules()[r.IntN(len(relaxingRules()))])
		}
		docs = append(docs, policy.Input{Data: []byte(b.String()), File: string(layer), Layer: layer})
	}
	return docs
}

// TestNoLowerLayerRelaxesABuiltinDecision is the property of SEC-24: under any combination of
// lower-layer documents that try to relax it, each built-in decision stays blocked by the
// same rule. In enforce it is the enforced decision. In observe (the built-in rules take the
// policy mode) it is the would-block decision: the record's own decision with enforced false
// whenever every document is in observe; only when a lower document in enforce mode decides ask
// (A.5.3, hard pass) is that ask the enforced decision and the block the record's would
// member. The documents are
// evaluated twice: as compile.Effective gives them, when it accepts them (it refuses an
// overlapping relaxation with POL-E031, so the hook never runs them), and without the
// semantic checks, which every combination reaches.
func TestNoLowerLayerRelaxesABuiltinDecision(t *testing.T) {
	t.Parallel()
	r := rand.New(rand.NewPCG(255, 24)) //nolint:gosec // G404: a fixed seed keeps the property test reproducible; no security use.
	accepted := 0
	for range 40 {
		docs := randomDocs(r)
		policies := []*compile.EffectivePolicy{unchecked(t, docs...)}
		if p, err := effective(docs...); err == nil {
			policies, accepted = append(policies, p), accepted+1
		}
		for _, p := range policies {
			observe := p.Compiled.PolicyMode == policy.ModeObserve
			// The hard pass of A.5.3 exists only when a document is in enforce mode. With every
			// document in observe, criterion 3 holds as written: blocked by the rule, not enforced.
			mixed := observe && slices.ContainsFunc(docs, func(d policy.Input) bool {
				return strings.Contains(string(d.Data), "\nmode: enforce\n")
			})
			for _, tc := range cases() {
				for _, client := range clients() {
					d, _ := decide(t, p, client, tc.op)
					held := d.Decision == "blocked" && d.RuleID == tc.rule && d.Enforced != observe
					if mixed && d.Would != nil {
						// An enforcing lower layer's ask is the enforced decision; the built-in
						// block is the would-block decision beside it.
						held = held || d.Decision == "ask" && d.Mode == "enforce" && d.Enforced &&
							d.Would.Decision == "blocked" && d.Would.RuleID == tc.rule
					}
					if !held {
						t.Fatalf("%s/%s: %s by %s (enforced %v, observe %v) under\n%s", tc.name, client, d.Decision, d.RuleID, d.Enforced, observe, texts(docs))
					}
				}
			}
		}
	}
	if accepted == 0 {
		t.Error("no generated combination passed policy.Check: the checked path was not exercised")
	}
}

func texts(docs []policy.Input) string {
	var b strings.Builder
	for _, d := range docs {
		b.Write(d.Data)
		b.WriteString("---\n")
	}
	return b.String()
}
