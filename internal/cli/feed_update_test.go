// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/internal/scan/feed"
)

// The tests of secruna feed update (scan-engine §8.8 "secruna feed update protocol" step 4; FR-1.14, SEC-10). The download and
// verification are tested in internal/scan/feed and the whole command in TestFeedUpdateCommand; in TestFeedUpdateOutput the
// update step is injected, and the test checks what secruna feed update prints and its exit code.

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

// TestScanOpensNoConnection (SEC-10, NFR-1.4): secruna scan gives the same bytes whether the proxy of the
// environment is reachable (as set by the environment of the test run) or not; it attempts no connection, also
// none whose error it would ignore; and in the sources of the binary only the feed command refers to the update.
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

	attempts := countConnections(t)
	reachable := scan()

	for _, name := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY"} {
		t.Setenv(name, "http://127.0.0.1:9") // nothing listens: every attempt would fail
	}

	if diff := cmp.Diff(reachable, scan()); diff != "" {
		t.Errorf("scan output differs with the update server unreachable (-reachable +unreachable):\n%s", diff)
	}

	if n := attempts(); n != 0 {
		t.Errorf("scan attempted %d connections, want none", n)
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

	if diff := cmp.Diff([]string{"internal/cli/feed.go: newFeed"}, updateCallers(t)); diff != "" {
		t.Errorf("declarations that refer to the feed update (-want +got):\n%s", diff)
	}
}

// countConnections replaces, until the test ends, the default transport and the default resolver by ones that
// refuse and count every attempt. The default transport stays an *http.Transport, because the feed update clones
// it. The counter is first proved to see the feed update and a dial by name, so that zero means no attempt.
func countConnections(t *testing.T) func() int64 {
	t.Helper()

	var count atomic.Int64

	refuse := func(context.Context, string, string) (net.Conn, error) {
		count.Add(1)
		return nil, errors.New("connection refused by the test")
	}

	transport, resolver := http.DefaultTransport, net.DefaultResolver

	t.Cleanup(func() { http.DefaultTransport, net.DefaultResolver = transport, resolver })

	http.DefaultTransport = &http.Transport{DialContext: refuse}
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: refuse}

	if _, err := feed.Update(t.Context(), feed.UpdateOptions{Home: t.TempDir()}); !errors.Is(err, feed.ErrDownload) || count.Load() == 0 {
		t.Fatalf("the counter does not see the feed update (error %v)", err)
	}

	count.Store(0)

	if conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", "github.com:443"); err == nil {
		_ = conn.Close()

		t.Fatal("the counter let a dial through")
	}

	if count.Load() == 0 {
		t.Fatal("the counter does not see a dial by name")
	}

	count.Store(0)

	return count.Load
}

const feedImportPath = "github.com/secruna/secruna/internal/scan/feed"

// updateCallers names the declarations that refer to the feed update in the non-test files of cmd, internal and
// pkg (the sources of the binary) outside internal/scan/feed itself.
func updateCallers(t *testing.T) []string {
	t.Helper()

	root := os.DirFS("../..")

	var callers []string

	for _, dir := range []string{"cmd", "internal", "pkg"} {
		err := fs.WalkDir(root, dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}

			switch {
			case d.IsDir() && (d.Name() == "testdata" || path == "internal/scan/feed"):
				return fs.SkipDir
			case d.IsDir(), !strings.HasSuffix(path, ".go"), strings.HasSuffix(path, "_test.go"):
				return nil
			}

			src, err := fs.ReadFile(root, path)
			if err != nil {
				return err
			}

			found, err := fileUpdateCallers(path, src)
			callers = append(callers, found...)

			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	return callers
}

// fileUpdateCallers returns "name: declaration" for every declaration of one source file that refers to a function
// of internal/scan/feed that downloads, under whatever name the file imports the package. A dot import hides the
// references, so it is returned itself.
func fileUpdateCallers(name string, src []byte) ([]string, error) {
	f, err := parser.ParseFile(token.NewFileSet(), name, src, 0)
	if err != nil {
		return nil, err
	}

	var locals, callers []string // a file may import the package under more than one name

	for _, imp := range f.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			return nil, err
		}

		switch {
		case path != feedImportPath:
		case imp.Name == nil:
			locals = append(locals, "feed")
		case imp.Name.Name == ".":
			callers = append(callers, name+": dot import")
		default:
			locals = append(locals, imp.Name.Name)
		}
	}

	downloads := []string{"Update", "UpdateFromBuild", "UpdateInUse", "UpdateInUseWith", "UpdateKeySet", "RotateKeys"}

	for _, d := range f.Decls {
		caller := name + ": package scope"
		if fn, ok := d.(*ast.FuncDecl); ok {
			caller = name + ": " + fn.Name.Name
		}

		ast.Inspect(d, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok && slices.Contains(downloads, sel.Sel.Name) {
				if id, ok := sel.X.(*ast.Ident); ok && slices.Contains(locals, id.Name) && !slices.Contains(callers, caller) {
					callers = append(callers, caller)
				}
			}

			return true
		})
	}

	return callers, nil
}

// TestFileUpdateCallers proves that the source check sees the update under another import name, through a dot
// import and in a package variable.
func TestFileUpdateCallers(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, alias, body string
		want              []string
	}{
		{"plain", "", "func run() { feed.Update() }", []string{"x.go: run"}},
		{"alias", "f ", "func run() { _ = f.Update() }", []string{"x.go: run"}},
		{"alias of the key rotation", "f ", "func run() { f.RotateKeys() }", []string{"x.go: run"}},
		{"dot import", ". ", "func run() { Update() }", []string{"x.go: dot import"}},
		{"package variable", "", "var update = feed.UpdateFromBuild", []string{"x.go: package scope"}},
		{"selection only", "", "func run() { feed.Select() }", nil},
	} {
		got, err := fileUpdateCallers("x.go", []byte("package x\nimport "+tc.alias+strconv.Quote(feedImportPath)+"\n"+tc.body+"\n"))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}

		if diff := cmp.Diff(tc.want, got); diff != "" {
			t.Errorf("%s (-want +got):\n%s", tc.name, diff)
		}
	}
}
