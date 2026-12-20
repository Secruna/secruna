// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/internal/scan/feed"
)

// The tests of secruna feed update (scan-engine §8.8 "secruna feed update protocol" step 4; FR-1.14, SEC-10). The download and
// verification are tested in internal/scan/feed; here the update step is injected, and the tests check what
// secruna feed update prints and its exit code.

func TestFeedUpdateOutput(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name           string
		res            feed.UpdateResult
		err            error
		code           int
		stdout, stderr string
	}{{
		name: "updated", res: feed.UpdateResult{Version: 4, PublishedAt: "2026-11-24T10:00:00.000Z", Date: "2026-11-24", Entries: 7},
		code: cli.ExitOK, stdout: "updated\nversion  4\ndate     2026-11-24\nentries  7\n",
	}, {
		name: "equal", res: feed.UpdateResult{Version: 4, Date: "2026-11-24", UpToDate: true},
		code: cli.ExitOK, stdout: "already up to date (version 4 of 2026-11-24)\n",
	}, {
		name: "downgrade", err: fmt.Errorf("%w: version 2 is lower than the current version 4", feed.ErrDowngrade),
		code: cli.ExitFindings, stderr: "secruna feed: update refused: feed: feed_downgrade_refused: version 2 is lower than the current version 4\n",
	}, {
		name: "redirect", err: fmt.Errorf("%w: to the host %q", feed.ErrRedirect, "evil.example.com"),
		code: cli.ExitFindings, stderr: "secruna feed: update refused: feed: redirect refused: to the host \"evil.example.com\"\n",
	}} {
		var stdout, stderr bytes.Buffer

		code := cli.FeedUpdate(t.Context(), func(context.Context) (feed.UpdateResult, error) { return tc.res, tc.err }, &stdout, &stderr)

		if diff := cmp.Diff([]any{tc.code, tc.stdout, tc.stderr}, []any{code, stdout.String(), stderr.String()}); diff != "" {
			t.Errorf("%s: exit, stdout, stderr (-want +got):\n%s", tc.name, diff)
		}
	}
}

// TestScanOpensNoConnection is criterion 5 (SEC-10, NFR-1.4): secruna scan gives the same bytes whether the
// proxy of the environment is reachable (as set by the environment of the test run) or not, and no code path of
// scan reaches the update: feed.Update is referred to by the feed command only.
func TestScanOpensNoConnection(t *testing.T) {
	repo := filepath.Join(t.TempDir(), "repo")
	materialise(t, repo)
	feedHome(t, "")

	scan := func() string {
		stdout, stderr, code := runCLI(t, "scan", repo, "--format", "json", "--fail-on", "none", "--deterministic", "--today", "2026-11-25")
		if code != cli.ExitOK {
			t.Fatalf("scan: exit %d\n%s", code, stderr)
		}

		return stdout
	}

	reachable := scan()

	for _, name := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY"} {
		t.Setenv(name, "http://127.0.0.1:9") // nothing listens: every attempt would fail
	}

	if diff := cmp.Diff(reachable, scan()); diff != "" {
		t.Errorf("scan output differs with the update server unreachable (-reachable +unreachable):\n%s", diff)
	}

	var res struct {
		Run struct {
			NetworkUsed  *bool    `json:"network_used"`
			NetworkHosts []string `json:"network_hosts"`
		} `json:"run"`
	}
	if err := json.Unmarshal([]byte(reachable), &res); err != nil || res.Run.NetworkUsed == nil || *res.Run.NetworkUsed || len(res.Run.NetworkHosts) != 0 {
		t.Errorf("run.network_used %v, run.network_hosts %v (err %v); want false and none", res.Run.NetworkUsed, res.Run.NetworkHosts, err)
	}

	if diff := cmp.Diff([]string{"newFeed"}, updateCallers(t)); diff != "" {
		t.Errorf("functions that refer to feed.Update (-want +got):\n%s", diff)
	}
}

// updateCallers names the functions of the non-test files of internal/cli and internal/scan/engine that refer to
// feed.Update, feed.UpdateFromBuild, feed.UpdateInUse, feed.UpdateInUseWith, feed.UpdateKeySet or feed.RotateKeys (the update of the known-bad feed, the one network path of Scan v0.1).
func updateCallers(t *testing.T) []string {
	t.Helper()

	var callers []string

	for _, dir := range []string{".", "../scan/engine"} {
		names, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}

		for _, name := range names {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}

			src, err := os.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}

			f, err := parser.ParseFile(token.NewFileSet(), name, src, 0)
			if err != nil {
				t.Fatal(err)
			}

			for _, d := range f.Decls {
				fn, ok := d.(*ast.FuncDecl)
				if !ok {
					continue
				}

				ast.Inspect(fn, func(n ast.Node) bool {
					if sel, ok := n.(*ast.SelectorExpr); ok && (sel.Sel.Name == "Update" || sel.Sel.Name == "UpdateFromBuild" || sel.Sel.Name == "UpdateInUse" || sel.Sel.Name == "UpdateInUseWith" || sel.Sel.Name == "UpdateKeySet" || sel.Sel.Name == "RotateKeys") {
						if id, ok := sel.X.(*ast.Ident); ok && id.Name == "feed" && !slices.Contains(callers, fn.Name.Name) {
							callers = append(callers, fn.Name.Name)
						}
					}

					return true
				})
			}
		}
	}

	return callers
}
