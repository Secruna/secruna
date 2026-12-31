// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package action

import (
	"fmt"
	"io/fs"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

// countingFS wraps h and counts, per name, how often the file system is asked.
func countingFS(h hostFS, asked map[string]int) hostFS {
	return hostFS{
		os:       h.os,
		lstat:    func(name string) (bool, error) { asked[name]++; return h.lstat(name) },
		readlink: func(name string) (string, error) { asked["-> "+name]++; return h.readlink(name) },
	}
}

// treeFS is a file system of directories and links (name -> target); every other name is absent.
func treeFS(osName string, dirs []string, links map[string]string) hostFS {
	return hostFS{
		os: osName,
		lstat: func(name string) (bool, error) {
			if _, ok := links[name]; ok {
				return true, nil
			}
			for _, d := range dirs {
				if d == name {
					return false, nil
				}
			}
			if strings.HasSuffix(name, "/denied") {
				return false, fs.ErrPermission
			}
			return false, fs.ErrNotExist
		},
		readlink: func(name string) (string, error) {
			if target, ok := links[name]; ok {
				return target, nil
			}
			return "", fs.ErrInvalid
		},
	}
}

// The words of one command share their directories. Below a directory that does not exist one
// answer settles all of them: on a network or automounter home each question may take 10 ms.
func TestLookupsAskOncePerName(t *testing.T) {
	asked := map[string]int{}
	ctx := PathContext{OS: goosLinux, Home: "/home/u", Cwd: "/home/alice/src/app"}
	ctx.Lookups = newLookups(countingFS(treeFS(goosLinux, []string{"/home"}, nil), asked))
	for i := range 4096 {
		word := fmt.Sprintf("acme-arg-%04d", i)
		got, info := NormalisePath(word, ctx)
		if got != "/home/alice/src/app/"+word || info.Exists || info.Unresolved {
			t.Fatalf("NormalisePath(%q) = %q, %+v", word, got, info)
		}
	}
	if want := map[string]int{"/home": 1, "/home/alice": 1}; !maps.Equal(asked, want) {
		t.Errorf("questions to the file system: %v, want %v", asked, want)
	}
	if all, disk := ctx.Lookups.Asked(); disk != 2 || all != 2*4096 {
		t.Errorf("Asked = %d, %d, want 8192, 2", all, disk)
	}
}

// Remembered answers never change a result: the direct file system is the oracle.
func TestLookupsSameResult(t *testing.T) {
	t.Parallel()
	host := treeFS(goosLinux, []string{"/", "/w", "/w/repo", "/w/repo/src", "/real", "/real/deep"}, map[string]string{
		"/w/link": "/real/deep", "/w/repo/up": "../..", "/w/loop": "loop", "/w/repo/gone": "/nowhere/x", "/w/chain": "link",
	})
	parts := []string{"w", "repo", "src", "link", "up", "loop", "gone", "chain", "real", "deep", "denied", "..", ".", "", "x", "a b", "é"}
	r := rand.New(rand.NewPCG(7, 240)) //nolint:gosec // G404: deterministic test input, not a secret
	shared := PathContext{OS: goosLinux, Home: "/w", Lookups: newLookups(host)}
	links, unresolved := 0, 0
	for range 5000 {
		words := make([]string, 1+r.IntN(6))
		for i := range words {
			words[i] = parts[r.IntN(len(parts))]
		}
		word := []string{"", "/", "~/"}[r.IntN(3)] + strings.Join(words, "/")
		shared.Cwd = []string{"", "/w/repo", "/w/link", "/gone/dir"}[r.IntN(4)]
		direct := shared
		direct.Lookups = nil
		want, wantInfo := normalisePath(word, direct, host)
		got, info := NormalisePath(word, shared)
		if got != want || info != wantInfo {
			t.Fatalf("word %q in %q: got %q %+v, want %q %+v", word, shared.Cwd, got, info, want, wantInfo)
		}
		if info.SymlinkResolved {
			links++
		}
		if info.Unresolved {
			unresolved++
		}
	}
	if links == 0 || unresolved == 0 {
		t.Errorf("links %d, unresolved %d: the comparison would be vacuous", links, unresolved)
	}
}

// Normalise, NewScopes and a later NormalisePath of one call share the answers.
func TestLookupsSharedByOneCall(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	disk := NewLookups()
	gone := filepath.Join(base, "gone", "src", "app")
	env := Env{OS: runtime.GOOS, Home: base, Mode: "interactive", ModeSource: "default", Time: fakeEnv(normVector{}).Time, Lookups: disk}
	raw := fmt.Sprintf(`{"session_id":"s","cwd":%q,"tool_name":"Bash","tool_input":{"command":"cat a b c d"}}`, gone)
	a, err := Normalise("claude-code", "PreToolUse", []byte(raw), env)
	if err != nil {
		t.Fatal(err)
	}
	if a.Repo.Root != "" || a.Repo.Remote != RemoteNone {
		t.Fatalf("repository %+v of a directory that does not exist", a.Repo)
	}
	_, first := disk.Asked()
	ctx := PathContext{OS: env.OS, Home: env.Home, Cwd: a.CWD, Lookups: disk}
	if _, err := NewScopes(ctx, a.WorkspaceRoots, nil); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"a", "b", "sub/c", "../d"} {
		if _, info := NormalisePath(w, ctx); info.Unresolved {
			t.Errorf("%q is unresolved", w)
		}
	}
	// The case-folded home of NewScopes is a name of its own on macOS.
	if _, now := disk.Asked(); now-first > strings.Count(filepath.ToSlash(base), "/")+1 {
		t.Errorf("the later steps asked the file system %d more times", now-first)
	}
	if again, err := Normalise("claude-code", "PreToolUse", []byte(raw), env); err != nil || again.Fingerprint != a.Fingerprint {
		t.Errorf("second call: %v, fingerprint %q, want %q", err, again.Fingerprint, a.Fingerprint)
	}
}

// The search for .git skips the directories that are known not to exist, and still finds the
// repository above them.
func TestRepoIdentitySkipsMissingDirectories(t *testing.T) {
	dir := writeFiles(t, fixtureRoot(t), map[string]string{
		".git/HEAD":   "ref: refs/heads/main\n",
		".git/config": "[remote \"origin\"]\n\turl = https://example.com/acme/one.git\n",
	})
	asked := map[string]int{}
	deep := filepath.Join(dir, "gone", "a", "b", "c")
	got := repoIdentityOn(deep, countingFS(realFS(), asked))
	if want := repoIdentity(dir); got != want || got.Remote != "example.com/acme/one" {
		t.Errorf("identity %+v, want %+v", got, want)
	}
	for name, n := range asked {
		if strings.Contains(name, "/gone/") || n > 1 {
			t.Errorf("asked %d times for %s", n, name)
		}
	}
}

// The limit of maxRepoLevels counts the skipped directories too.
func TestRepoIdentityLevelLimitCountsMissingDirectories(t *testing.T) {
	dir := writeFiles(t, fixtureRoot(t), map[string]string{
		".git/HEAD":   "ref: refs/heads/main\n",
		".git/config": "[remote \"origin\"]\n\turl = https://example.com/acme/one.git\n",
	})
	for levels, want := range map[int]string{maxRepoLevels: "example.com/acme/one", maxRepoLevels + 1: RemoteNone} {
		if got := repoIdentity(filepath.Join(dir, strings.Repeat("d/", levels))); got.Remote != want {
			t.Errorf("%d levels: remote %q, want %q", levels, got.Remote, want)
		}
	}
}

// The generated mapping is the one that clientmap.yaml holds. To write it again after a change of the
// file: tools/go test ./pkg/action -run TestGeneratedClientMap -update-generated.
func TestGeneratedClientMap(t *testing.T) {
	want, err := parseClientMap(clientMapYAML)
	if err != nil {
		t.Fatal(err)
	}
	if *updateGenerated {
		if err := os.WriteFile("clientmap.gen.go", clientMapSource(t, want), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	if !reflect.DeepEqual(generatedClientMap(), want) {
		t.Error("clientmap.gen.go is not current; run this test with -update-generated and then make fmt")
	}
}

// BenchmarkClientMap is the cost of the mapping in a new process, which every hook call is.
func BenchmarkClientMap(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		if generatedClientMap() == nil {
			b.Fatal("no mapping")
		}
	}
}

// BenchmarkNormalisePathShared is the cost of a word whose directories are already known.
func BenchmarkNormalisePathShared(b *testing.B) {
	ctx := PathContext{OS: goosLinux, Home: "/home/u", Cwd: "/home/alice/src/app", Lookups: newLookups(treeFS(goosLinux, []string{"/home"}, nil))}
	b.ReportAllocs()
	for b.Loop() {
		if _, info := NormalisePath("acme-arg-0001", ctx); info.Unresolved {
			b.Fatal("unresolved")
		}
	}
}
