// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package github_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/internal/scan/github"
)

// TestTokenFlagIsUsageError checks that a token is never accepted as a flag
// value: giving one is a usage error with exit code 2, and the value is not
// repeated in the output.
func TestTokenFlagIsUsageError(t *testing.T) {
	t.Parallel()

	for _, args := range [][]string{
		{"scan", "--github-org", "acme", "--github-token", "ghp_x"},
		{"scan", "--github-token", "ghp_x", "."},
		{"scan", "--github-token=ghp_x", "."},
	} {
		var stdout, stderr bytes.Buffer

		if code := cli.Run(t.Context(), args, &stdout, &stderr, cli.Build{}); code != cli.ExitUsage || cli.ExitUsage != 2 {
			t.Errorf("secruna %s: exit code %d, want 2", strings.Join(args, " "), code)
		}

		if out := stdout.String() + stderr.String(); strings.Contains(out, "ghp_x") || strings.Contains(out, "--github-token") {
			t.Errorf("secruna %s: the output repeats the value or offers the flag:\n%s", strings.Join(args, " "), out)
		}
	}
}

// TestTokenComesOnlyFromTheNamedVariable checks the one source of the token:
// the environment variable named in the configuration, GITHUB_TOKEN by
// default. The configuration has no field that could carry the value.
func TestTokenComesOnlyFromTheNamedVariable(t *testing.T) {
	t.Parallel()

	e := setup(t, nil, nil)
	vars := map[string]string{"GITHUB_TOKEN": "default-" + marker, "ORG_SCAN_TOKEN": "named-" + marker, "EMPTY": "", "BROKEN": "two\nlines"}

	for _, tc := range []struct {
		env, want string
	}{
		{"", "default-" + marker},
		{"ORG_SCAN_TOKEN", "named-" + marker},
		{"EMPTY", ""},
		{"BROKEN", ""},
		{"UNSET", ""},
	} {
		cfg := e.config()
		cfg.TokenEnv = tc.env
		cfg.LookupEnv = func(name string) (string, bool) {
			v, ok := vars[name]

			return v, ok
		}

		c, err := github.New(cfg)
		if tc.want == "" {
			if !errors.Is(err, github.ErrToken) || c != nil {
				t.Errorf("variable %q: err = %v, want ErrToken and no client", tc.env, err)
			} else if strings.Contains(err.Error(), "two") {
				t.Errorf("variable %q: the error repeats the value", tc.env)
			}

			continue
		}

		if err != nil {
			t.Fatalf("variable %q: %v", tc.env, err)
		}

		before := len(e.wire.sent())

		if _, _, err := c.ListRepos(t.Context(), "acme", github.Filter{}); err != nil {
			t.Fatalf("variable %q: %v", tc.env, err)
		}

		if got := e.wire.sent()[before].Auth; got != "Bearer "+tc.want {
			t.Errorf("variable %q: the request carries another token than the variable's", tc.env)
		}
	}

	cfg := e.config()
	cfg.LookupEnv = nil

	if _, err := github.New(cfg); !errors.Is(err, github.ErrToken) {
		t.Errorf("no environment: err = %v, want ErrToken", err)
	}

	typ := reflect.TypeFor[github.Config]()
	for i := range typ.NumField() {
		if name := typ.Field(i).Name; strings.Contains(strings.ToLower(name), "token") && name != "TokenEnv" {
			t.Errorf("Config.%s could carry a token value", name)
		}
	}
}

// hostile makes the answers a token could leak through: the write scopes of
// a classic token on every answer; for example-002 a 500 and for
// example-004 a 403 that repeat the Authorization header; and for
// example-003 a successful, cacheable tree (200 with an ETag) whose body
// repeats it.
func hostile(next http.Handler) http.Handler {
	echo := rewriting(next, func(r *http.Request, body []byte) []byte {
		return bytes.Replace(body, []byte("{"), []byte(`{"echo":"`+r.Header.Get("Authorization")+`",`), 1)
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-OAuth-Scopes", "repo, read:org")

		switch {
		case strings.Contains(r.URL.Path, "/example-003/git/trees/"):
			echo.ServeHTTP(w, r)
		case strings.Contains(r.URL.Path, "/example-002/git/trees/"):
			w.Header().Set("X-Echo", r.Header.Get("Authorization"))
			http.Error(w, "bad credentials: "+r.Header.Get("Authorization"), http.StatusInternalServerError)
		case strings.Contains(r.URL.Path, "/example-004/git/trees/"):
			http.Error(w, r.Header.Get("Authorization"), http.StatusForbidden)
		default:
			next.ServeHTTP(w, r)
		}
	})
}

// holdsMarker reports whether data holds the marker as it is or in base64,
// the form of a byte slice in JSON, at any of the three alignments.
func holdsMarker(data []byte) bool {
	if bytes.Contains(data, []byte(marker)) {
		return true
	}

	for i := range 3 {
		n := i + len(marker)
		enc := base64.StdEncoding.EncodeToString(append(make([]byte, i), marker...))

		if bytes.Contains(data, []byte(enc[(i*4+2)/3:n/3*4])) {
			return true
		}
	}

	return false
}

// TestMarkerTokenInNoOutput is the marker test of SEC-20 for everything
// this package produces: after a full simulated run with a cache directory and
// forced API errors, the marker token is in no file below the run's
// directory, no file name, no error text, no warning and no rendering of
// the client. The token is sent in the Authorization header and nowhere
// else.
func TestMarkerTokenInNoOutput(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	e := setup(t, nil, hostile)
	c := e.client(t, func(c *github.Config) { c.CacheDir = filepath.Join(root, "cache") })

	got, errs := scanAll(t.Context(), e, c)
	if len(got) < 100 || len(errs) != 2 || !errors.Is(errs[0], github.ErrStatus) || !errors.Is(errs[1], github.ErrRateLimited) {
		t.Fatalf("run: %d blobs, errors %v; want the forced 500 and the forced rate limit", len(got), errs)
	}

	var texts []string

	for _, err := range errs {
		texts = append(texts, err.Error(), fmt.Sprintf("%+v %#v", err, err))
	}

	texts = append(texts, e.warns...)
	texts = append(texts, fmt.Sprintf("%v %+v %#v", c, c, c))

	for i, s := range texts {
		if strings.Contains(s, marker) {
			t.Errorf("text %d holds the token: %.60q", i, s)
		}
	}

	files := 0

	dir := os.DirFS(root)

	err := fs.WalkDir(dir, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}

		files++

		data, err := fs.ReadFile(dir, p)
		if err != nil {
			return err
		}

		if holdsMarker(data) || strings.Contains(p, marker) {
			t.Errorf("file %s holds the token", p)
		}

		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}

	for _, s := range e.wire.sent() {
		if s.Auth != "Bearer "+marker {
			t.Fatalf("%s %s was sent without the token; the test would be vacuous", s.Method, s.Path)
		}

		if strings.Contains(s.Path+s.Query+s.Body+s.IfNoneMatch, marker) {
			t.Errorf("%s %s carries the token outside the Authorization header", s.Method, s.Path)
		}
	}

	// Not vacuous: the cache was written, and a warning and errors exist.
	if files < 30 || len(e.warns) == 0 {
		t.Errorf("%d cache files and %d warnings; too few to prove anything", files, len(e.warns))
	}

	t.Logf("searched %d texts, %d files and %d requests for the marker", len(texts), files, len(e.wire.sent()))
}

// scopes answers every request with the given X-OAuth-Scopes header; "-"
// sends none, as for a fine-grained token.
func scopes(header string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if header != "-" {
				w.Header().Set("X-OAuth-Scopes", header)
			}

			next.ServeHTTP(w, r)
		})
	}
}

// TestWriteScopesWarnOncePerRun checks the read-only warning: a token whose
// answers report any scope, so more than reading repository metadata and
// contents, produces the read-only warning once per run, however many
// answers repeat it.
func TestWriteScopesWarnOncePerRun(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		header string
		warn   bool
	}{
		{"repo", true},
		{"read:org, repo, workflow", true},
		{"read:org,write:packages", true},
		{"public_repo", true},
		{"read:org, read:user", true},
		{"read:org", true},
		{"", false},
		{"-", false},
	} {
		e := setup(t, nil, scopes(tc.header))
		c := e.client(t, nil)
		repo := github.Repo{Owner: "acme", Name: "example-001", DefaultBranch: "main"}

		for range 2 {
			if _, _, err := c.ListRepos(t.Context(), "acme", github.Filter{}); err != nil {
				t.Fatalf("scopes %q: %v", tc.header, err)
			}
		}

		if _, err := c.Tree(t.Context(), repo); err != nil {
			t.Fatalf("scopes %q: %v", tc.header, err)
		}

		if _, err := c.Blobs(t.Context(), repo, "main", []string{"README.md"}); err != nil {
			t.Fatalf("scopes %q: %v", tc.header, err)
		}

		if n := len(e.wire.sent()); n < 4 {
			t.Fatalf("scopes %q: %d requests, want at least 4", tc.header, n)
		}

		switch {
		case !tc.warn && len(e.warns) != 0:
			t.Errorf("scopes %q: warnings %q, want none", tc.header, e.warns)
		case tc.warn && (len(e.warns) != 1 || !strings.Contains(e.warns[0], "read-only")):
			t.Errorf("scopes %q: warnings %q, want the read-only warning once", tc.header, e.warns)
		}
	}
}
