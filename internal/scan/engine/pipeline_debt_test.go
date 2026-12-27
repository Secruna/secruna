// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/schema"
)

// A missing discovery row must fail before a readable or refused candidate
// can turn into a file without the evidence its model producers should emit.
func TestWalkedMissingDiscoveryRow(t *testing.T) {
	for _, unit := range []string{"local/acme", UserUnit} {
		for _, refused := range []string{"", "permission_denied"} {
			t.Run(unit+"/"+refused, func(t *testing.T) {
				file := discover.File{
					Path: "settings.json", Content: []byte(`{}`), Refused: refused,
					Pattern: discover.Pattern{Client: "claude-code", Path: unit + "/settings.json", Format: "json"},
				}
				_, err := withDiscoveryRows([]discover.File{file}, nil)
				if err == nil {
					t.Fatal("missing discovery row silently accepted")
				}
			})
		}
	}
}

// TestResolveErrorClass injects each kind of discover.Resolve failure:
// a PATH that does not exist, is no directory or lies in no git
// work tree is a usage error (exit 2); an I/O or permission failure on a
// valid PATH is an internal error (exit 3, FR-1.10); a cancelled run stays a
// cancellation. No error text carries the PATH.
func TestResolveErrorClass(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	cancelled, stop := context.WithCancel(t.Context())
	stop()

	const (
		usage = iota
		internal
		cancelledRun
	)

	for _, tc := range []struct {
		name string
		ctx  context.Context
		path string
		err  error
		want int
	}{
		{"no work tree", t.Context(), dir, discover.ErrNoUnit, usage},
		{"absent", t.Context(), filepath.Join(dir, "absent"), fmt.Errorf("discover: resolve PATH: %w", &fs.PathError{Op: "lstat", Path: dir, Err: syscall.ENOENT}), usage},
		{"not a directory", t.Context(), file, errors.New("discover: PATH is not a directory"), usage},
		{"below a file", t.Context(), filepath.Join(file, "x"), fmt.Errorf("discover: resolve PATH: %w", &fs.PathError{Op: "lstat", Path: file, Err: syscall.ENOTDIR}), usage},
		{"permission on a valid PATH", t.Context(), dir, fmt.Errorf("discover: lstat .git: %w", &fs.PathError{Op: "lstat", Path: dir, Err: fs.ErrPermission}), internal},
		{"I/O failure on a valid PATH", t.Context(), dir, errors.New("discover: .git is neither a directory nor a regular file"), internal},
		{"cancelled", cancelled, dir, context.Canceled, cancelledRun},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := classifyResolve(tc.ctx, tc.path, tc.err)
			if got == nil {
				t.Fatal("classifyResolve returned nil for a failed resolution (fail open)")
			}

			class := internal
			switch {
			case errors.Is(got, ErrUsage):
				class = usage
			case errors.Is(got, context.Canceled):
				class = cancelledRun
			}

			if class != tc.want {
				t.Errorf("class = %d (%v), want %d", class, got, tc.want)
			}

			if strings.Contains(got.Error(), dir) {
				t.Errorf("error %q carries the PATH", got)
			}
		})
	}
}

// TestBuildKeepsOneFindingPerHitInInputOrder pins the contract of Build that
// runRule relies on when it pairs built[i] with ev.Hits[i]:
// one finding per raw hit, in input order, with no dedupe and no sorting,
// even when two hits have the same identity or arrive out of document order.
func TestBuildKeepsOneFindingPerHitInInputOrder(t *testing.T) {
	t.Parallel()

	r := scn501Rule(t)
	doc := []member{{"mcpServers", []member{
		{"b", []member{{"command", "npx"}, {"env", []member{{"KEY", token(1)}}}}},
		{"a", []member{{"command", "npx"}, {"env", []member{{"KEY", token(2)}}}}},
	}}}
	raws := mcpRaws(t, r, ".mcp.json", render(doc, "  ", "\n"))
	if len(raws) != 2 {
		t.Fatalf("raws = %d, want 2", len(raws))
	}

	// Reverse document order, and the first hit twice (same identity).
	in := []Raw{raws[1], raws[0], raws[1]}

	got, err := Build(r, in)
	if err != nil {
		t.Fatal(err)
	}

	keys := make([]string, 0, len(got))
	for _, f := range got {
		keys = append(keys, f.Location.Key)
	}

	want := []string{"/mcpServers/a/env/KEY", "/mcpServers/b/env/KEY", "/mcpServers/a/env/KEY"}
	if diff := cmp.Diff(want, keys); diff != "" {
		t.Fatalf("finding keys (-want +got):\n%s", diff)
	}

	fps := []string{got[0].Fingerprint, got[1].Fingerprint, got[2].Fingerprint}
	if distinct := slices.Compact(slices.Sorted(slices.Values(fps))); len(distinct) != 3 {
		t.Errorf("fingerprints %v: a repeated identity must be numbered, not merged", fps)
	}
}

// TestRunRulesBuildFailureIsNotAssessed injects a hit that Build refuses (its
// path leaves the unit) into both plan paths of scoreRule: a unit aggregate
// and a rule that runs only on its plan. The rule is recorded as not assessed
// for the unit and never as clean; the other rule keeps its finding.
func TestRunRulesBuildFailureIsNotAssessed(t *testing.T) {
	aggregate := builtinRule(t, "SCN-704")

	planned := *aggregate
	planned.Requires = nil
	planned.Report.Aggregate = ""
	planned.Severity.Modifiers = []string{"git_tracked"}
	if !planOnly(&planned) || planOnly(aggregate) {
		t.Fatal("the rules do not cover both plan paths")
	}

	other := scn501Rule(t)
	good := mcpRaws(t, other, ".mcp.json", render(skeletonDoc(token(1)), "", "\n"))[0].Hit.Node

	for _, tc := range []struct {
		name string
		rule *rules.Rule
	}{{"unit aggregate", aggregate}, {"plan only", &planned}} {
		for _, file := range []string{"settings.json", "../settings.json"} {
			t.Run(tc.name+"/"+file, func(t *testing.T) {
				bad := model.Node{Kind: "file", Unit: acme, File: file, Scope: model.ScopeProject, Fields: []model.Member{
					{Key: "agent_config", Value: model.NewBool(true, model.Loc{})},
					{Key: "codeowners_owned", Value: model.NewBool(false, model.Loc{})},
				}}
				ru := rules.Unit{ID: acme, Nodes: []model.Node{good, bad}, Facts: rules.Facts{Inputs: []string{"codeowners"}}}

				p := newPool()
				defer p.close()

				res := Result{}
				if err := runRules(t.Context(), []*rules.Rule{other, tc.rule}, ru, "repo", &res, map[string]bool{}, p); err != nil {
					t.Fatal(err)
				}

				wantIDs := []string{other.ID, tc.rule.ID}
				var wantNA []schema.NotAssessed
				if file != "settings.json" {
					wantIDs = wantIDs[:1]
					wantNA = []schema.NotAssessed{{RuleID: tc.rule.ID, Unit: acme, Reason: "rule_skipped", Detail: detailBuild}}
				}

				var ids []string
				for _, f := range res.Findings {
					ids = append(ids, f.RuleID)
				}
				if diff := cmp.Diff(wantIDs, ids); diff != "" {
					t.Errorf("findings (-want +got):\n%s", diff)
				}
				if diff := cmp.Diff(wantNA, res.NotAssessed); diff != "" {
					t.Errorf("not assessed (-want +got):\n%s", diff)
				}
			})
		}
	}
}

// TestFailedStep: an internal error of Scan names the step it happened in
// with a fixed text and stays unwrappable; a usage error and an error from
// elsewhere name none.
func TestFailedStep(t *testing.T) {
	repo := writeRepo(t, map[string]string{".mcp.json": `{"mcpServers":{}}`})

	broken := *scn501Rule(t)
	broken.Match = rules.Match{Branches: []rules.Branch{{Name: "none"}}}
	broken.Severity.Modifiers = []string{"no_such_modifier"}

	_, evaluate := Scan(t.Context(), Options{Paths: []string{repo}, Rules: []*rules.Rule{&broken}, Scope: "repo"})
	_, noUnit := Scan(t.Context(), Options{Paths: []string{t.TempDir()}, Scope: "repo"})

	t.Setenv("HOME", "relative")
	t.Setenv("USERPROFILE", "relative")
	_, home := Scan(t.Context(), Options{Scope: "user"})

	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"rule that does not compile", evaluate, "evaluate the rules"},
		{"no home directory", home, "resolve the user roots"},
		{"usage error", noUnit, ""},
		{"foreign error", errors.New("open " + repo), ""},
		{"wrapped", fmt.Errorf("outer: %w", inStep(stepWalk, fs.ErrPermission)), "walk the unit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := FailedStep(tc.err); got != tc.want {
				t.Errorf("FailedStep(%v) = %q, want %q", tc.err, got, tc.want)
			}
		})
	}

	if evaluate == nil || home == nil || !errors.Is(noUnit, ErrUsage) {
		t.Errorf("errors = %v, %v, %v; want two internal errors and a usage error", evaluate, home, noUnit)
	}
	if !errors.Is(inStep(stepWalk, fs.ErrPermission), fs.ErrPermission) {
		t.Error("inStep hides the error it wraps")
	}
}
