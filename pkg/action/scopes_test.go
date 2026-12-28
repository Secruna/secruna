// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package action

import (
	"errors"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/schema/conformance"
)

// lexicalHome replaces {HOME} in a vector without a file-system fixture. It does not exist,
// and it is not below a temporary directory: the home of the fixture vectors is, and on macOS
// a path below it is inside the scope temp.
const lexicalHome = "/srv/vectors/Home"

// scopeVector is one line of paths.jsonl with the members scope matching reads
// (guard-classification §9.2). The member glob is an addition to the design's format: it names the
// secrets glob of §4.4 that the vector is the in-scope or the out-of-scope witness of.
type scopeVector struct {
	pathVector

	Roots  []string `json:"roots"`
	Glob   string   `json:"glob"`
	Expect struct {
		Unresolved bool     `json:"unresolved"`
		In         []string `json:"in"`
		NotIn      []string `json:"not_in"`
	} `json:"expect"`
}

// run normalises the vector's input and builds the scopes of its context. The workspace roots
// are the member roots, or the working directory without it (§4.4: cwd outside a repository).
func (v scopeVector) run(t *testing.T) (string, *Scopes) {
	t.Helper()

	ctx := PathContext{OS: v.OS, Home: v.Home, Cwd: v.Cwd, Env: vectorEnv(v.pathVector)}

	roots := v.Roots
	if roots == nil {
		roots = []string{v.Cwd}
	}

	scopes, err := NewScopes(ctx, roots, nil)
	if err != nil {
		t.Fatalf("%s: NewScopes: %v", v.ID, err)
	}

	path, info := NormalisePath(v.Input, ctx)
	if info.Unresolved != v.Expect.Unresolved {
		t.Fatalf("%s: unresolved = %t, want %t", v.ID, info.Unresolved, v.Expect.Unresolved)
	}

	return path, scopes
}

// loadScopeVectors returns the vectors of paths.jsonl that can run on this host: a vector
// with the member fs runs only on its own os, in a temporary directory.
func loadScopeVectors(t *testing.T) []scopeVector {
	t.Helper()

	root := fixtureRoot(t)

	load := func(p conformance.Placeholders) []conformance.Vector {
		file, err := conformance.Load(os.DirFS(pathsConformanceDir), "paths.jsonl", p)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}

		return file.Vectors
	}

	lexical := load(conformance.Placeholders{Home: lexicalHome, Workspace: lexicalHome + "/Work/repo", FS: "/srv/vectors/fs"})
	onDisk := load(conformance.Placeholders{Home: root + "/Home", Workspace: root + "/Home/Work/repo", FS: root})

	var out []scopeVector

	for i := range lexical {
		var v scopeVector
		if err := lexical[i].Decode(&v); err != nil {
			t.Fatalf("%s: %v", lexical[i].ID, err)
		}

		if v.FS != nil {
			if v.OS != runtime.GOOS {
				continue
			}

			v = scopeVector{}
			if err := onDisk[i].Decode(&v); err != nil {
				t.Fatalf("%s: %v", onDisk[i].ID, err)
			}

			makeFixture(t, root, *v.FS)
		}

		out = append(out, v)
	}

	return out
}

// Scope membership of every vector of paths.jsonl: each scope of expect.in holds the
// normalised path, no scope of expect.not_in does, and an unresolved path is in no scope
// (§4.3).
func TestScopesConformance(t *testing.T) {
	t.Parallel()

	builtin := []string{ScopeWorkspace, ScopeHome, ScopeTemp, ScopeSecrets, ScopeGuard}
	checked := 0

	for _, v := range loadScopeVectors(t) {
		for _, scope := range slices.Concat(v.Expect.In, v.Expect.NotIn) {
			if !slices.Contains(builtin, scope) {
				t.Fatalf("%s: %q is not a built-in scope", v.ID, scope)
			}
		}

		t.Run(v.ID, func(t *testing.T) {
			path, scopes := v.run(t)

			notIn := v.Expect.NotIn
			if v.Expect.Unresolved {
				notIn = builtin
			}

			for _, scope := range v.Expect.In {
				if !scopes.InScope(path, scope) {
					t.Errorf("%q is not in %s", path, scope)
				}
			}

			for _, scope := range notIn {
				if scopes.InScope(path, scope) {
					t.Errorf("%q is in %s", path, scope)
				}
			}
		})

		checked += len(v.Expect.In) + len(v.Expect.NotIn)
	}

	t.Logf("%d scope memberships checked on %s", checked, runtime.GOOS)

	if checked == 0 {
		t.Error("no vector has expect.in or expect.not_in")
	}
}

// Every secrets glob of §4.4 has an in-scope and an out-of-scope
// vector. A witness names its glob in the member glob; the named glob itself must match the
// in-scope witness, and no secrets glob may match the out-of-scope one. A %USERPROFILE% glob
// needs Windows witnesses of its own: a vector for the "~" form does not count for it.
func TestScopesSecretsCoverage(t *testing.T) {
	t.Parallel()

	type witnesses struct{ in, out []string }

	seen := map[string]*witnesses{}

	for osName, want := range map[string]int{osDarwin: 39, osLinux: 38, osWindows: 40} {
		globs := builtinGlobs(osName, ScopeSecrets)
		if len(globs) != want {
			t.Errorf("%s: %d secrets globs, want the %d of §4.4", osName, len(globs), want)
		}

		for _, glob := range globs {
			seen[glob] = &witnesses{}
		}
	}

	// 43 entries of the table, and the 23 home entries again in their %USERPROFILE% form.
	if len(seen) != 66 {
		t.Errorf("%d distinct secrets globs, want the 66 of §4.4", len(seen))
	}

	for _, v := range loadScopeVectors(t) {
		if v.Glob == "" {
			continue
		}

		w := seen[v.Glob]
		if w == nil || !slices.Contains(builtinGlobs(v.OS, ScopeSecrets), v.Glob) {
			t.Errorf("%s: its glob is not a secrets glob of %s", v.ID, v.OS)

			continue
		}

		path, scopes := v.run(t)
		in, out := slices.Contains(v.Expect.In, ScopeSecrets), slices.Contains(v.Expect.NotIn, ScopeSecrets)
		named := false

		for _, g := range scopes.globs[ScopeSecrets] {
			named = named || (g.text == v.Glob && g.glob.Match(path))
		}

		switch {
		case in == out:
			t.Errorf("%s: a witness needs secrets in exactly one of expect.in and expect.not_in", v.ID)
		case in && named && scopes.InScope(path, ScopeSecrets):
			w.in = append(w.in, v.ID)
		case out && !named && !scopes.InScope(path, ScopeSecrets):
			w.out = append(w.out, v.ID)
		default:
			t.Errorf("%s: %q, glob %q: named glob matches = %t, in secrets = %t", v.ID, path, v.Glob,
				named, scopes.InScope(path, ScopeSecrets))
		}
	}

	globs := make([]string, 0, len(seen))
	for glob := range seen {
		globs = append(globs, glob)
	}

	slices.Sort(globs)

	for _, glob := range globs {
		w := seen[glob]
		if len(w.in) == 0 || len(w.out) == 0 {
			t.Errorf("glob %q: in-scope vectors %v, out-of-scope vectors %v; want at least one of each", glob, w.in, w.out)
		}

		t.Logf("%-40s in %v out %v", glob, w.in, w.out)
	}
}

// Replay every witness of a glob that all systems share on each OS, including Windows drive
// paths, separators, case folding and the %USERPROFILE% spelling of the named built-in glob.
func TestScopesSharedWitnessesPerOS(t *testing.T) {
	t.Parallel()

	vectors := loadScopeVectors(t)
	for _, osName := range []string{osLinux, osDarwin, osWindows} {
		t.Run(osName, func(t *testing.T) {
			ctx, scopes := scopeEnv(t, osName)
			checked := map[string]int{}
			for _, v := range vectors {
				if v.OS != osLinux || !slices.Contains(slices.Concat(secretsHome(), secretsAnywhere()), v.Glob) {
					continue
				}

				t.Run(v.ID, func(t *testing.T) {
					input := strings.ReplaceAll(v.Input, v.Cwd, ctx.Cwd)
					input = strings.ReplaceAll(input, v.Home, ctx.Home)
					glob := v.Glob
					if osName == osWindows {
						if strings.HasPrefix(input, "/") {
							input = "D:" + input
						}
						input = strings.ReplaceAll(input, "/", `\`)
						if rest, ok := strings.CutPrefix(glob, "~"); ok {
							glob = "%USERPROFILE%" + rest
						}
					}
					if osName != osLinux {
						input = strings.ToUpper(input)
					}

					path, info := normalisePath(input, ctx, noFS())
					want := slices.Contains(v.Expect.In, ScopeSecrets)
					if info.Unresolved || scopes.InScope(path, ScopeSecrets) != want {
						t.Fatalf("scope membership mismatch: unresolved=%t, want secrets=%t", info.Unresolved, want)
					}

					found := false
					for _, g := range scopes.globs[ScopeSecrets] {
						if g.text == glob {
							found = true
							if g.glob.Match(path) != want {
								t.Error("named glob membership mismatch")
							}
						}
					}
					if !found {
						t.Error("named glob missing")
					}
				})
				checked[v.Glob]++
			}
			for _, glob := range slices.Concat(secretsHome(), secretsAnywhere()) {
				if checked[glob] < 2 {
					t.Errorf("glob %q: %d witnesses, want at least an in/out pair", glob, checked[glob])
				}
			}
		})
	}
}

// scopeEnv is the context of the unit tests of one operating system. Nothing in it exists,
// and the file system is not consulted.
func scopeEnv(t *testing.T, osName string) (PathContext, *Scopes) {
	t.Helper()

	var (
		ctx   PathContext
		roots []string
		guard []string
	)

	switch osName {
	case osLinux:
		ctx = PathContext{OS: osLinux, Home: "/home/u", Cwd: "/work/repo", Env: map[string]string{"TMPDIR": "/run/user/1000/tmp/"}}
		roots = []string{"/work/repo", "/work/lib"}
		guard = []string{"/var/lib/secruna/**", "**/.secruna/**", "~/.claude/settings.json"}
	case osDarwin:
		ctx = PathContext{OS: osDarwin, Home: "/Home/U", Cwd: "/Work/Repo", Env: map[string]string{"TMPDIR": "/private/var/folders/ab/cdef/T/"}}
		roots = []string{"/Work/Repo"}
		guard = []string{"/var/db/secruna/**", "/Library/Application Support/ClaudeCode/managed-settings.json"}
	default:
		ctx = PathContext{OS: osWindows, Home: `C:\Profiles\Me`, Cwd: `C:\Work\Acme`, Env: map[string]string{
			"TEMP": `C:\Profiles\Me\AppData\Local\Temp`, "TMP": `D:\Tmp`,
			"APPDATA": `C:\Profiles\Me\AppData\Roaming`, "LOCALAPPDATA": `C:\Profiles\Me\AppData\Local`,
		}}
		roots = []string{`C:\Work\Acme`}
		guard = []string{`C:\ProgramData\Secruna\**`}
	}

	scopes, err := newScopes(ctx, roots, guard, noFS())
	if err != nil {
		t.Fatalf("newScopes(%s): %v", osName, err)
	}

	return ctx, scopes
}

// The scopes workspace, home, temp and guard per operating system (§4.4), and the secrets
// entries that differ between the systems. A path is given as NormalisePath returns it.
func TestScopesPerOS(t *testing.T) {
	t.Parallel()

	const all = "workspace home temp secrets guard"

	cases := []struct {
		os   string
		path string
		in   string
	}{
		{osLinux, "/work/repo", "workspace"},
		{osLinux, "/work/lib/a/b.go", "workspace"},
		{osLinux, "/work/repo2/a", ""},
		{osLinux, "/work/Repo/a", ""},
		{osLinux, "/home/u", "home"},
		{osLinux, "/home/u/notes/a.md", "home"},
		{osLinux, "/home/uu/a", ""},
		{osLinux, "/tmp/a", "temp"},
		{osLinux, "/var/tmp/a/b", "temp"},
		{osLinux, "/run/user/1000/tmp/a", "temp"},
		{osLinux, "/private/tmp/a", ""},
		{osLinux, "/tmpx/a", ""},
		{osLinux, "/var/lib/secruna/state.json", "guard"},
		{osLinux, "/work/repo/.secruna/policy.yaml", "workspace guard"},
		{osLinux, "/home/u/.claude/settings.json", "home guard"},
		{osLinux, "/var/db/secruna/state.json", ""},
		{osLinux, "/home/u/.local/share/keyrings/x", "home secrets"},
		{osLinux, "/home/u/Library/Keychains/x", "home"},
		{osLinux, "", ""},
		{osDarwin, "/work/repo/src/a.go", "workspace"},
		{osDarwin, "/home/u/documents/a", "home"},
		{osDarwin, "/private/tmp/a", "temp"},
		{osDarwin, "/private/var/folders/zz/yyyy/t/a", "temp"},
		{osDarwin, "/private/var/folders/ab/cdef/t/a", "temp"},
		{osDarwin, "/private/var/folders/zz/t/a", ""},
		{osDarwin, "/private/var/folders/zz/yyyy/c/a", ""},
		{osDarwin, "/tmp/a", ""},
		{osDarwin, "/var/db/secruna/state.json", "guard"},
		{osDarwin, "/library/application support/claudecode/managed-settings.json", "guard"},
		{osDarwin, "/home/u/library/keychains/x", "home secrets"},
		{osDarwin, "/library/keychains/x", "secrets"},
		{osDarwin, "/home/u/.local/share/keyrings/x", "home"},
		{osWindows, "c:/work/acme/src/a.go", "workspace"},
		{osWindows, "c:/work/acme2/a.go", ""},
		{osWindows, "c:/profiles/me/documents/a", "home"},
		{osWindows, "c:/profiles/me/appdata/local/temp/a", "home temp"},
		{osWindows, "d:/tmp/a", "temp"},
		{osWindows, "c:/windows/temp/a", "temp"},
		{osWindows, "c:/windows/a", ""},
		{osWindows, "c:/programdata/secruna/state.json", "guard"},
		{osWindows, "c:/profiles/me/.ssh/config", "home secrets"},
		{osWindows, "c:/profiles/me/appdata/roaming/microsoft/credentials/a", "home secrets"},
		{osWindows, "c:/profiles/me/appdata/local/microsoft/credentials/a", "home secrets"},
		{osWindows, "c:/profiles/me/appdata/roaming/gcloud/a", "home secrets"},
		{osWindows, "c:/profiles/me/library/keychains/x", "home"},
		{osWindows, "//server/share/a", ""},
	}

	for _, tc := range cases {
		t.Run(tc.os+" "+tc.path, func(t *testing.T) {
			t.Parallel()

			_, scopes := scopeEnv(t, tc.os)

			for _, scope := range strings.Fields(all) {
				want := slices.Contains(strings.Fields(tc.in), scope)
				if got := scopes.InScope(tc.path, scope); got != want {
					t.Errorf("InScope(%q, %s) on %s = %t, want %t", tc.path, scope, tc.os, got, want)
				}
			}

			if scopes.InScope(tc.path, "custom") {
				t.Errorf("InScope(%q) is true for a scope that does not exist", tc.path)
			}
		})
	}
}

// §4.4 notes: the template files match **/.env.* on every system.
func TestScopesEnvTemplates(t *testing.T) {
	t.Parallel()

	for _, osName := range []string{osLinux, osDarwin, osWindows} {
		ctx, scopes := scopeEnv(t, osName)

		for _, input := range []string{".env.example", ".env.sample", ".env.template", "deploy/.env.example", "~/.env.template", "/srv/app/.env.sample"} {
			path, info := normalisePath(input, ctx, noFS())
			if info.Unresolved || !scopes.InScope(path, ScopeSecrets) {
				t.Errorf("%s: %q (%q) is not in secrets", osName, input, path)
			}
		}
	}
}

// Matching is case-insensitive exactly where step 9 folds.
func TestScopesKeychainCase(t *testing.T) {
	t.Parallel()

	cases := []struct {
		os    string
		input string
		want  bool
	}{
		{osDarwin, "~/Library/Keychains/x", true},
		{osDarwin, "~/library/keychains/x", true},
		{osDarwin, "~/LIBRARY/KEYCHAINS/X", true},
		{osDarwin, "~/LiBrArY/kEyChAiNs/x", true},
		{osDarwin, "/Library/KEYCHAINS/x", true},
		{osLinux, "~/.local/share/keyrings/x", true},
		{osLinux, "~/.Local/share/keyrings/x", false},
		{osLinux, "~/.local/share/Keyrings/x", false},
		{osLinux, "~/.SSH/config", false},
		{osWindows, `~\.SSH\Config`, true},
	}

	for _, tc := range cases {
		t.Run(tc.os+" "+tc.input, func(t *testing.T) {
			t.Parallel()

			ctx, scopes := scopeEnv(t, tc.os)

			path, info := normalisePath(tc.input, ctx, noFS())
			if got := scopes.InScope(path, ScopeSecrets); info.Unresolved || got != tc.want {
				t.Errorf("%s: %q (%q, unresolved %t) in secrets = %t, want %t", tc.os, tc.input, path, info.Unresolved, got, tc.want)
			}
		})
	}
}

// The Windows credential entries below %APPDATA% and %LOCALAPPDATA% also hold for the default
// locations in the profile, so that an absent or redirected variable does not drop them.
func TestScopesWindowsAppDataDefault(t *testing.T) {
	t.Parallel()

	for name, env := range map[string]map[string]string{
		"absent":     nil,
		"redirected": {"APPDATA": `D:\Roam`, "LOCALAPPDATA": `D:\Local`},
	} {
		scopes, err := newScopes(PathContext{OS: osWindows, Home: `C:\Profiles\Me`, Env: env}, nil, nil, noFS())
		if err != nil {
			t.Fatalf("%s: newScopes: %v", name, err)
		}

		paths := map[string]bool{
			"c:/profiles/me/appdata/roaming/microsoft/credentials/a": true,
			"c:/profiles/me/appdata/local/microsoft/credentials/a":   true,
			"c:/profiles/me/appdata/roaming/gcloud/a":                true,
			"c:/profiles/me/appdata/roaming/other/a":                 false,
			"d:/roam/microsoft/credentials/a":                        env != nil,
			"d:/local/microsoft/credentials/a":                       env != nil,
			"d:/roam/gcloud/a":                                       env != nil,
		}
		for path, want := range paths {
			if got := scopes.InScope(path, ScopeSecrets); got != want {
				t.Errorf("%s: InScope(%q, secrets) = %t, want %t", name, path, got, want)
			}
		}
	}
}

// A workspace root and a variable value are directories, not patterns: a glob character in
// them is text.
func TestScopesDirectoryWithGlobCharacters(t *testing.T) {
	t.Parallel()

	linux := PathContext{OS: osLinux, Home: "/home/u", Env: map[string]string{"TMPDIR": "/scratch/t[1]"}}
	windows := PathContext{OS: osWindows, Home: `C:\Profiles\Me`, Env: map[string]string{"TEMP": `D:\T[1]`, "APPDATA": `D:\Roam[1]`}}

	cases := []struct {
		ctx             PathContext
		root, scope     string
		inside, outside string
	}{
		{linux, "/w/app[1]", ScopeWorkspace, "/w/app[1]/a", "/w/app1/a"},
		{linux, "/w/a*b?", ScopeWorkspace, "/w/a*b?/a", "/w/axbx/a"},
		{linux, "/w/`x`/", ScopeWorkspace, "/w/`x`/a", "/w/x/a"},
		{linux, "/w/app[1]", ScopeTemp, "/scratch/t[1]/a", "/scratch/t1/a"},
		{windows, `\\?\C:\W\App`, ScopeWorkspace, "c:/w/app/a", "c:/w/app1/a"},
		{windows, `C:\W\App[1]`, ScopeWorkspace, "c:/w/app[1]/a", "c:/w/app1/a"},
		{windows, `C:\W\App[1]`, ScopeTemp, "d:/t[1]/a", "d:/t1/a"},
		{windows, `C:\W\App[1]`, ScopeSecrets, "d:/roam[1]/gcloud/a", "d:/roam1/gcloud/a"},
	}

	for _, tc := range cases {
		scopes, err := newScopes(tc.ctx, []string{tc.root}, nil, noFS())
		if err != nil {
			t.Errorf("root %q: newScopes: %v", tc.root, err)

			continue
		}

		if !scopes.InScope(tc.inside, tc.scope) || scopes.InScope(tc.outside, tc.scope) {
			t.Errorf("root %q: %s holds %q = %t, %q = %t; want true, false", tc.root, tc.scope,
				tc.inside, scopes.InScope(tc.inside, tc.scope), tc.outside, scopes.InScope(tc.outside, tc.scope))
		}
	}

	// Its links are resolved like those of any other root.
	host := hostFS{
		os:       osLinux,
		lstat:    func(name string) (bool, error) { return name == "/w/link[1]", nil },
		readlink: func(string) (string, error) { return "/real[2]", nil },
	}

	scopes, err := newScopes(PathContext{OS: osLinux, Home: "/home/u"}, []string{"/w/link[1]"}, nil, host)
	if err != nil || !scopes.InScope("/real[2]/a", ScopeWorkspace) || scopes.InScope("/w/link[1]/a", ScopeWorkspace) {
		t.Errorf("linked root: the workspace is not the target of the link (err %v)", err)
	}
}

// The value of a temp variable that is inside a location of secrets or guard, or above one, is
// refused: a redirected environment would otherwise make that location temporary.
func TestScopesTempOverlapsProtected(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name, os, variable, value string
		refused                   bool
	}{
		{"credential directory", osLinux, "TMPDIR", "/home/u/.ssh", true},
		{"below a credential directory", osLinux, "TMPDIR", "/home/u/.aws/cache", true},
		{"above a credential directory", osLinux, "TMPDIR", "/home/u/.config", true},
		{"above a credential file", osLinux, "TMPDIR", "/home/u/.docker", true},
		{"above a pattern segment", osLinux, "TMPDIR", "/home/u/.kube", true},
		{"secret name anywhere", osLinux, "TMPDIR", "/srv/.secrets/x", true},
		{"guard directory", osLinux, "TMPDIR", "/var/lib/secruna", true},
		{"below a guard directory", osLinux, "TMPDIR", "/srv/.secruna/x", true},
		{"above a guard directory", osLinux, "TMPDIR", "/var/lib", true},
		{"above a guard file", osLinux, "TMPDIR", "/home/u/.claude", true},
		{"another case on linux", osLinux, "TMPDIR", "/home/u/.SSH", false},
		{"beside a credential directory", osLinux, "TMPDIR", "/home/u/.ssh2", false},
		{"below the parent of a credential directory", osLinux, "TMPDIR", "/home/u/.config/tmp", false},
		{"another case on macOS", osDarwin, "TMPDIR", "/Home/U/.SSH", true},
		{"above the keychains", osDarwin, "TMPDIR", "/Library", true},
		{"system default on macOS", osDarwin, "TMPDIR", "/private/var/folders/ab/cdef/T/", false},
		{"credential directory in TEMP", osWindows, "TEMP", `C:\Profiles\Me\.SSH`, true},
		{"credential directory in TMP", osWindows, "TMP", `C:\Profiles\Me\.aws`, true},
		{"above the credential store", osWindows, "TEMP", `C:\Profiles\Me\AppData\Local`, true},
		{"above a guard directory on windows", osWindows, "TMP", `C:\ProgramData`, true},
		{"system default on windows", osWindows, "TEMP", `C:\Profiles\Me\AppData\Local\Temp`, false},
	}

	guards := map[string][]string{
		osLinux:   {"/var/lib/secruna/**", "**/.secruna/**", "~/.claude/settings.json"},
		osDarwin:  {"/var/db/secruna/**"},
		osWindows: {`C:\ProgramData\Secruna\**`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx, _ := scopeEnv(t, tc.os)
			ctx.Env = map[string]string{tc.variable: tc.value}

			scopes, err := newScopes(ctx, nil, guards[tc.os], noFS())
			if tc.refused && (scopes != nil || !errors.Is(err, ErrBadScope)) {
				t.Errorf("%s=%s: newScopes gives a set = %t, error %v; want no set and ErrBadScope", tc.variable, tc.value, scopes != nil, err)
			}

			if !tc.refused && (scopes == nil || err != nil) {
				t.Errorf("%s=%s: newScopes: %v", tc.variable, tc.value, err)
			}

			if err != nil && strings.Contains(err.Error(), tc.value) {
				t.Error("the error repeats the value")
			}
		})
	}
}

// Scopes that cannot be built are refused; a nil set and an absent variable match nothing.
func TestNewScopesFailsClosed(t *testing.T) {
	t.Parallel()

	linux := PathContext{OS: osLinux, Home: "/home/u", Cwd: "/work/repo"}

	cases := []struct {
		name  string
		ctx   PathContext
		roots []string
		guard []string
		want  error
	}{
		{"unknown operating system", PathContext{OS: "plan9", Home: "/home/u"}, nil, nil, ErrBadScope},
		{"no home directory", PathContext{OS: osLinux}, nil, nil, ErrBadScope},
		{"relative home directory", PathContext{OS: osLinux, Home: "home/u"}, nil, nil, ErrBadScope},
		{"unresolved workspace root", linux, []string{"$FOO/repo"}, nil, ErrBadScope},
		{"empty workspace root", linux, []string{""}, nil, ErrBadScope},
		{"relative root with a glob character", linux, []string{"app[1]"}, nil, ErrBadScope},
		{"root with a glob character and a variable", linux, []string{"/w/$FOO/app[1]"}, nil, ErrBadScope},
		{"root with a glob character and a percent variable", globCtx(osWindows), []string{`C:\%FOO%\app[1]`}, nil, ErrBadScope},
		{"root with a glob character and NUL", linux, []string{"/w/app[1]\x00"}, nil, ErrBadScope},
		{"root with a glob character, not known to be in NFC", linux, []string{"/w/cafe\u0301[1]"}, nil, ErrBadScope},
		{"extended root with a glob character", globCtx(osWindows), []string{`\\?\C:\app[1]`}, nil, ErrBadScope},
		{"temp above the home directory, with a glob character", PathContext{OS: osLinux, Home: "/h[1]/u", Env: map[string]string{"TMPDIR": "/h[1]"}}, nil, nil, ErrBadScope},
		{"unresolved variable value", PathContext{OS: osLinux, Home: "/home/u", Env: map[string]string{"TMPDIR": "$FOO/tmp"}}, nil, nil, ErrBadScope},
		{"relative variable value", PathContext{OS: osLinux, Home: "/home/u", Cwd: "/w", Env: map[string]string{"TMPDIR": "tmp"}}, nil, nil, ErrBadScope},
		{"invalid guard glob", linux, nil, []string{"/var/lib/secruna/["}, ErrBadGlob},
		{"relative guard glob", linux, nil, []string{".secruna/**"}, ErrBadGlob},
		{"unsupported guard class", linux, nil, []string{"**/[!.]*.key"}, ErrBadGlob},
		{"windows guard variable", globCtx(osWindows), nil, []string{"**/%APPDATA%/x"}, ErrBadGlob},
		{"temp at the root", PathContext{OS: osLinux, Home: "/home/u", Env: map[string]string{"TMPDIR": "/"}}, nil, nil, ErrBadScope},
		{"temp at the home directory", PathContext{OS: osLinux, Home: "/home/u", Env: map[string]string{"TMPDIR": "/home/u"}}, nil, nil, ErrBadScope},
		{"temp above the home directory", PathContext{OS: osDarwin, Home: "/Users/u", Env: map[string]string{"TMPDIR": "/USERS"}}, nil, nil, ErrBadScope},
		{"temp at a drive root", PathContext{OS: osWindows, Home: `C:\Users\u`, Env: map[string]string{"TEMP": `D:\`}}, nil, nil, ErrBadScope},
		{"temp at a UNC share root", PathContext{OS: osWindows, Home: `C:\Users\u`, Env: map[string]string{"TEMP": `\\server\share`}}, nil, nil, ErrBadScope},
		{"tmp at an extended UNC share root", PathContext{OS: osWindows, Home: `C:\Users\u`, Env: map[string]string{"TMP": `\\?\UNC\server\share\`}}, nil, nil, ErrBadScope},
		{"temp at the profile", PathContext{OS: osWindows, Home: `C:\Users\u`, Env: map[string]string{"TMP": `c:\users\U`}}, nil, nil, ErrBadScope},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			scopes, err := newScopes(tc.ctx, tc.roots, tc.guard, noFS())
			if !errors.Is(err, tc.want) || scopes != nil {
				t.Errorf("newScopes = %v, %v; want nil and %v", scopes, err, tc.want)
			}
		})
	}

	var none *Scopes
	if none.InScope("/home/u/.ssh/config", ScopeSecrets) {
		t.Error("a nil scope set holds a path")
	}

	// Without TMPDIR the entry $TMPDIR/** is absent, and without roots the workspace is empty.
	scopes, err := newScopes(linux, nil, nil, noFS())
	if err != nil {
		t.Fatalf("newScopes: %v", err)
	}

	if scopes.InScope("/work/repo/a", ScopeWorkspace) || scopes.InScope("/work/repo/a", ScopeTemp) || scopes.InScope("/work/repo/a", ScopeGuard) {
		t.Error("a path is in a scope that has no glob")
	}

	// A temp root below the home directory or beside it is accepted.
	for _, dir := range []string{"/home/u/tmp", "/home/u2", "/scratch"} {
		ctx := PathContext{OS: osLinux, Home: "/home/u", Env: map[string]string{"TMPDIR": dir}}
		scopes, err := newScopes(ctx, nil, nil, noFS())
		if err != nil || !scopes.InScope(dir+"/a", ScopeTemp) || scopes.InScope("/home/u/.ssh/id", ScopeTemp) {
			t.Errorf("TMPDIR=%s: temp scope wrong (err %v)", dir, err)
		}
	}

	// A subdirectory of a network share is a usable temp root.
	ctx := PathContext{OS: osWindows, Home: `C:\Users\u`, Env: map[string]string{"TEMP": `\\server\share\tmp`}}
	scopes, err = newScopes(ctx, nil, nil, noFS())
	if err != nil || !scopes.InScope("//server/share/tmp/a", ScopeTemp) || scopes.InScope("//server/share/other/a", ScopeTemp) {
		t.Errorf("UNC temp subdirectory: scope membership wrong (err %v)", err)
	}
}
