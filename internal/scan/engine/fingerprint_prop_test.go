// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/rules"
)

// spec describes one generated .mcp.json with exactly one literal secret, in
// the env of the server target under the key secretKey.
type spec struct {
	servers   []string // in file order
	target    string
	envKeys   []string // of the target, in file order; one of them is secretKey
	secretKey string
	secret    string
	args      []string
	reversed  bool // member order inside every server object
	extra     bool // unrelated members and lines: a top-level key, a server, an env reference
}

// layout is how and where the file is written.
type layout struct{ root, rel, indent, nl string }

// doc returns the document of the file checked out at root. The target
// server holds root twice, as its cwd and in an args element, as a real file
// does: the checkout directory reaches the engine only through the content
// of the file, which must not enter the fingerprint.
func (s spec) doc(root string) []member {
	var servers []member
	for _, name := range s.servers {
		env := []member{{"HOME_DIR", "${HOME}"}}
		if name == s.target {
			env = nil
			for i, k := range s.envKeys {
				v := fmt.Sprintf("${VAR_%d}", i)
				if k == s.secretKey {
					v = s.secret
				}
				env = append(env, member{k, v})
			}
			if s.extra {
				env = append([]member{{"UNRELATED", "${UNRELATED}"}}, env...)
			}
		}
		args := make([]any, len(s.args))
		for i, a := range s.args {
			args[i] = a
		}
		ms := []member{{"command", "npx"}, {"args", args}, {"env", env}}
		if name == s.target {
			ms = append(ms, member{"cwd", root})
			args = append(args, root+"/bin/server.js")
			ms[1] = member{"args", args}
		}
		if s.reversed {
			slices.Reverse(ms)
		}
		servers = append(servers, member{name, ms})
	}
	doc := []member{{"mcpServers", servers}}
	if s.extra {
		first := member{"first-unrelated", []member{{"command", "node"}, {"args", []any{"a.js", "b.js"}}}}
		doc = []member{{"$schema", "https://example.com/mcp.schema.json"}, {"mcpServers", append([]member{first}, servers...)}}
	}
	return doc
}

func genSpec(rng *rand.Rand) spec {
	pick := func(xs ...string) string { return xs[rng.IntN(len(xs))] }
	s := spec{
		target:    pick("linear", "github", "files", "a/b", "tilde~name"),
		secretKey: pick("API_KEY", "LINEAR_API_KEY", "GITHUB_TOKEN", "0"),
		secret:    token(rng.IntN(20)),
		args:      []string{"-y", "@example/mcp", "--flag"}[:1+rng.IntN(3)],
		reversed:  rng.IntN(2) == 0,
	}
	s.servers = []string{"alpha", s.target, "omega"}[rng.IntN(2) : 2+rng.IntN(2)]
	s.envKeys = []string{"LOG_LEVEL", s.secretKey, "REGION"}[rng.IntN(2) : 2+rng.IntN(2)]
	return s
}

// outcome is what one variant of a file gives for its single finding.
type outcome struct {
	finding   Finding
	canonical string
}

// scan builds the finding of one variant. Discovery reports the file relative
// to the checkout directory; a path that still holds the directory is
// refused, so the directory cannot reach the fingerprint through the path.
func scan(t *testing.T, r *rules.Rule, s spec, l layout) outcome {
	t.Helper()
	data := render(s.doc(l.root), l.indent, l.nl)
	if fs, err := Build(r, mcpRaws(t, r, l.root+"/"+l.rel, data)); !errors.Is(err, ErrLocation) || fs != nil {
		t.Fatalf("Build() with the checkout directory in the path = %d findings, %v; want none and ErrLocation", len(fs), err)
	}
	fs, canonicals, err := build(r, mcpRaws(t, r, l.rel, data))
	if err != nil || len(fs) != 1 {
		t.Fatalf("build() = %d findings, %v; want 1", len(fs), err)
	}
	return outcome{fs[0], string(canonicals[0])}
}

// checkCanonical asserts acceptance criterion 4 on the canonical object: it
// has the five members of scan-engine §5.5 and nothing else, no number
// besides v, no absolute path, no part of the checkout directory and no
// secret material.
func checkCanonical(t *testing.T, canonical string, s spec, l layout) {
	t.Helper()
	var obj map[string]any
	if err := json.Unmarshal([]byte(canonical), &obj); err != nil {
		t.Fatalf("canonical object: %v", err)
	}
	if got := strings.Join(slices.Sorted(maps.Keys(obj)), ","); got != "anchor,discriminator,path,rule_id,v" {
		t.Errorf("canonical members = %s", got)
	}
	if obj["v"] != float64(1) {
		t.Errorf("v = %v, want 1", obj["v"])
	}
	for _, k := range []string{"anchor", "discriminator", "path", "rule_id"} {
		v, ok := obj[k].(string)
		if !ok {
			t.Errorf("%s is not a string: a number could be a line or a column", k)
		}
		if strings.Contains(v, l.root) || strings.Contains(v, "alice") {
			t.Errorf("%s holds the checkout directory: %s", k, v)
		}
		if windows(v, s.secret, 5) {
			t.Errorf("%s holds secret material: %s", k, v)
		}
	}
	path, _ := obj["path"].(string)
	if strings.HasPrefix(path, "/") || strings.Contains(path, ":") || strings.Contains(path, `\`) {
		t.Errorf("path is not unit-relative: %s", path)
	}
}

// TestFingerprintStabilityMatrix is the stability matrix of scan-engine
// §5.5 and §13.2 over generated variants of the SCN-501 finding: the
// fingerprint and the id stay the same when the key moves within its object,
// unrelated keys and lines are added, other array elements are reordered, the
// file is re-indented, line endings change to CRLF, the checkout directory
// changes and the secret is rotated; they change when the rule id, the path
// or the key changes (acceptance criteria 2 and 4, FR-1.6).
func TestFingerprintStabilityMatrix(t *testing.T) {
	t.Parallel()
	scn501, other := scn501Rule(t), scn501Rule(t)
	other.ID = "SCN-599"
	rng := rand.New(rand.NewPCG(13, 501)) //nolint:gosec // fixed seed: a reproducible generator, not a secret
	base := layout{root: "/home/alice/dev/app", rel: ".mcp.json", indent: "  ", nl: "\n"}

	same := map[string]func(*spec, *layout){
		"key moved within its object": func(s *spec, _ *layout) {
			s.envKeys = append(slices.Clone(s.envKeys[1:]), s.envKeys[0])
			s.servers = append(slices.Clone(s.servers[1:]), s.servers[0])
			s.reversed = !s.reversed
		},
		"unrelated keys and lines added": func(s *spec, _ *layout) { s.extra = true },
		"other array elements reordered": func(s *spec, _ *layout) { s.args = append(slices.Clone(s.args[1:]), s.args[0]) },
		"re-indented with tabs":          func(_ *spec, l *layout) { l.indent = "\t" },
		"re-indented with eight spaces":  func(_ *spec, l *layout) { l.indent = "        " },
		"written on one line":            func(_ *spec, l *layout) { l.indent = "" },
		"CRLF line endings":              func(_ *spec, l *layout) { l.nl = "\r\n" },
		"other checkout directory":       func(_ *spec, l *layout) { l.root = "/srv/build/workspace-17" },
		"checkout on another system":     func(_ *spec, l *layout) { l.root = "D:/work/checkouts/app" },
		"secret rotated":                 func(s *spec, _ *layout) { s.secret = token(21) },
	}
	differ := map[string]func(*spec, *layout){
		"path": func(_ *spec, l *layout) { l.rel = ".cursor/mcp.json" },
		"key":  func(s *spec, _ *layout) { rename(s, s.secretKey+"_V2") },
		"server name": func(s *spec, _ *layout) {
			s.servers[slices.Index(s.servers, s.target)] = "renamed"
			s.target = "renamed"
		},
	}

	lines := map[int]bool{}
	for i := range 40 {
		s := genSpec(rng)
		want := scan(t, scn501, s, base)
		checkCanonical(t, want.canonical, s, base)
		all, alll := s, base
		all.servers, all.envKeys, all.args = slices.Clone(s.servers), slices.Clone(s.envKeys), slices.Clone(s.args)
		for _, name := range slices.Sorted(maps.Keys(same)) {
			vs, vl := s, base
			vs.servers, vs.envKeys, vs.args = slices.Clone(s.servers), slices.Clone(s.envKeys), slices.Clone(s.args)
			same[name](&vs, &vl)
			same[name](&all, &alll)
			got := scan(t, scn501, vs, vl)
			checkCanonical(t, got.canonical, vs, vl)
			if got.canonical != want.canonical || got.finding.Fingerprint != want.finding.Fingerprint || got.finding.ID != want.finding.ID {
				t.Errorf("case %d, %s: the fingerprint changed:\n got %s %s\nwant %s %s",
					i, name, got.finding.Fingerprint, got.canonical, want.finding.Fingerprint, want.canonical)
			}
			lines[got.finding.Location.StartLine-want.finding.Location.StartLine] = true
		}
		if got := scan(t, scn501, all, alll); got.finding.Fingerprint != want.finding.Fingerprint {
			t.Errorf("case %d, every change at once: the fingerprint changed: %s", i, got.canonical)
		}
		if got := scan(t, other, s, base); got.finding.Fingerprint == want.finding.Fingerprint || got.finding.ID == want.finding.ID {
			t.Errorf("case %d: another rule id gives the same fingerprint: %s", i, got.canonical)
		}
		for _, name := range slices.Sorted(maps.Keys(differ)) {
			vs, vl := s, base
			vs.servers, vs.envKeys = slices.Clone(s.servers), slices.Clone(s.envKeys)
			differ[name](&vs, &vl)
			if got := scan(t, scn501, vs, vl); got.finding.Fingerprint == want.finding.Fingerprint || got.finding.ID == want.finding.ID {
				t.Errorf("case %d: another %s gives the same fingerprint: %s", i, name, got.canonical)
			}
		}
	}
	// The variants did move the finding: without that the matrix proves nothing
	// about line numbers.
	if len(lines) < 3 {
		t.Errorf("the variants moved the finding by %d different line offsets, want at least 3", len(lines))
	}
}

func rename(s *spec, to string) {
	s.envKeys[slices.Index(s.envKeys, s.secretKey)] = to
	s.secretKey = to
}
