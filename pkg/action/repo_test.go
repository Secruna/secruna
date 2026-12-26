// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package action

import (
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// credential is the userinfo of the fixture https-credentials and of the leak cases. It is
// the example of guard-classification §5, not a secret.
const credential = "token:x@"

// leaks reports whether r carries a part of a remote URL that an identity never holds: the
// credential of the fixtures or any userinfo.
func leaks(r Repo) bool {
	return strings.Contains(r.Remote, "token") || strings.Contains(r.Remote, "@")
}

// show prints r for a failure message. A result that leaks is withheld, so that no failure
// message carries a credential.
func show(r Repo) string {
	if leaks(r) {
		return "(withheld: the result carries userinfo of the remote URL)"
	}

	return "remote=" + r.Remote + " root=" + r.Root + " branch=" + r.Branch
}

// copyRepos copies testdata/repos into a temporary directory and returns it. A path element
// _git becomes .git, and {{root}} in a file becomes the directory (testdata/repos/README.md).
func copyRepos(t *testing.T) string {
	t.Helper()

	dst := fixtureRoot(t)

	out, err := os.OpenRoot(dst)
	if err != nil {
		t.Fatalf("open the temporary directory: %v", err)
	}

	defer func() { _ = out.Close() }()

	src := os.DirFS("testdata/repos")

	err = fs.WalkDir(src, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		target := strings.ReplaceAll("/"+p+"/", "/_git/", "/.git/")
		target = strings.Trim(target, "/")

		if d.IsDir() {
			return out.MkdirAll(target, 0o750)
		}

		data, err := fs.ReadFile(src, p)
		if err != nil {
			return err
		}

		data = []byte(strings.ReplaceAll(string(data), "{{root}}", filepath.ToSlash(dst)))

		return out.WriteFile(target, data, 0o600)
	})
	if err != nil {
		t.Fatalf("copy the fixture repositories: %v", err)
	}

	return dst
}

// TestRepoIdentityFixtures is the table test of guard-classification §10, row "Repository
// identity": every fixture repository yields its identity, its root and its branch, and the
// result is a valid repo member of secruna.action/v1.
func TestRepoIdentityFixtures(t *testing.T) {
	root := copyRepos(t)

	tests := []struct {
		name   string
		cwd    string // below the copy of testdata/repos
		remote string
		root   string // below the copy; empty: absent
		branch string
	}{
		{"scp-like", "scp", "github.com/acme/app", "scp", "main"},
		{"cwd below the root", "scp/src/deep", "github.com/acme/app", "scp", "main"},
		{"https with credentials", "https-credentials", "github.com/acme/app", "https-credentials", "feature/login"},
		{"ssh with a port, detached HEAD", "ssh-port", "gitlab.example.com:2222/group/sub/app", "ssh-port", ""},
		{"azure devops ssh", "azure-ssh", "dev.azure.com/acme/project/app", "azure-ssh", "main"},
		{"azure devops vs-ssh", "azure-vs-ssh", "dev.azure.com/acme/project/app", "azure-vs-ssh", "main"},
		{"azure devops https", "azure-https", "dev.azure.com/acme/project/app", "azure-https", "main"},
		{"worktree", "worktree/wt", "github.com/acme/tree", "worktree/wt", "task/wt"},
		{"main work tree of the worktree", "worktree/main", "github.com/acme/tree", "worktree/main", "main"},
		{"submodule", "submodule/lib", "github.com/acme/lib", "submodule/lib", "release"},
		{"superproject of the submodule", "submodule", "github.com/acme/super", "submodule", "main"},
		{"insteadOf, longest prefix", "insteadof", "git.example.com:2222/group/app", "insteadof", "main"},
		{"the only remote", "only-remote", "example.com/acme/only", "only-remote", "main"},
		{"the first remote", "first-remote", "example.com/acme/alpha", "first-remote", "main"},
		{"origin before an earlier remote", "origin-second", "example.com/acme/origin", "origin-second", "main"},
		{"file URL", "file-url", RemoteLocal, "file-url", "main"},
		{"no remotes", "no-remotes", RemoteLocal, "no-remotes", "main"},
		{"no .git", "no-git/dir", RemoteNone, "", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			want := Repo{Remote: tt.remote, Branch: tt.branch}
			if tt.root != "" {
				want.Root = slashedRoot(filepath.Join(root, tt.root))
			}

			got := RepoIdentity(filepath.Join(root, tt.cwd))
			if got != want {
				t.Fatalf("RepoIdentity:\n got %s\nwant %s", show(got), show(want))
			}

			a := minimal()
			a.Repo = got

			if Validate(a) != nil {
				t.Fatalf("the result is not a valid repo member of secruna.action/v1: %s", show(got))
			}
		})
	}
}

// TestRootForm: repo.root has the one form of abs_path in secruna.action/v1 on every
// operating system: forward slashes and a lower-case drive letter, so that a Windows root is
// "c:/...", never the "C:/..." the schema rejects.
func TestRootForm(t *testing.T) {
	for _, tt := range []struct{ in, want string }{
		{"C:/Users/Dev/app", "c:/Users/Dev/app"},
		{"Z:/", "z:/"},
		{"c:/src/app", "c:/src/app"},
		{"/home/dev/App", "/home/dev/App"},
		{"//server/share/x", "//server/share/x"},
	} {
		in, want := tt.in, tt.want
		got := slashedRoot(in)
		if got != want {
			t.Errorf("slashedRoot(%q) = %q, want %q", in, got, want)
		}

		a := minimal()
		a.Repo = Repo{Remote: RemoteLocal, Root: got}

		if err := Validate(a); err != nil {
			t.Errorf("slashedRoot(%q) = %q is not a repo.root of secruna.action/v1: %v", in, got, err)
		}
	}
}

// TestNormaliseRemote covers the URL forms of guard-classification §5 step 6. The rows
// "example" are the three examples of the section.
func TestNormaliseRemote(t *testing.T) {
	tests := []struct {
		name string
		url  string
		want string
	}{
		{"example scp-like", "git@github.com:Acme/App.git", "github.com/acme/app"},
		{"example https with a credential", "https://" + credential + "github.com/acme/app", "github.com/acme/app"},
		{"example ssh with a port", "ssh://git@gitlab.example.com:2222/group/sub/app.git", "gitlab.example.com:2222/group/sub/app"},
		{"ssh default port", "ssh://git@example.com:22/acme/app.git", "example.com/acme/app"},
		{"git+ssh default port", "git+ssh://git@example.com:22/acme/app.git", "example.com/acme/app"},
		{"git default port", "git://example.com:9418/acme/app.git", "example.com/acme/app"},
		{"http default port", "http://example.com:80/acme/app.git", "example.com/acme/app"},
		{"https default port", "https://example.com:443/acme/app.git", "example.com/acme/app"},
		{"https other port, trailing slash", "https://example.com:8443/acme/app/", "example.com:8443/acme/app"},
		{"host lower-cased, path case kept", "https://Example.COM/Acme/App.git", "example.com/Acme/App"},
		{"gitlab.com path lower-cased", "https://gitlab.com/Group/Sub/App.git", "gitlab.com/group/sub/app"},
		{"bitbucket.org path lower-cased", "git@bitbucket.org:Acme/App.git", "bitbucket.org/acme/app"},
		{"one trailing .git only", "https://example.com/acme/app.git.git", "example.com/acme/app.git"},
		{"github.com upper-case .GIT suffix", "https://github.com/Acme/App.GIT", "github.com/acme/app"},
		{"azure devops mixed-case .Git suffix", "git@ssh.dev.azure.com:v3/Acme/Project/App.Git", "dev.azure.com/acme/project/app"},
		{"github.com one trailing .git only, mixed case", "https://github.com/acme/app.git.GIT", "github.com/acme/app.git"},
		{"case-sensitive host keeps .GIT", "https://example.com/acme/App.GIT", "example.com/acme/App.GIT"},
		{"user segment, URL", "ssh://git@example.com/~alice/app.git", "example.com/app"},
		{"user segment, scp-like", "git@example.com:~alice/app.git", "example.com/app"},
		{"bitbucket server scm", "https://bitbucket.example.com/scm/proj/app.git", "bitbucket.example.com/proj/app"},
		{"scp-like without a user", "example.com:acme/app.git", "example.com/acme/app"},
		{"scp-like with an absolute path", "git@example.com:/srv/git/app.git", "example.com/srv/git/app"},
		{"azure devops ssh", "git@ssh.dev.azure.com:v3/Acme/Project/App", "dev.azure.com/acme/project/app"},
		{"azure devops vs-ssh", "acme@vs-ssh.visualstudio.com:v3/acme/project/app", "dev.azure.com/acme/project/app"},
		{"azure devops https", "https://acme@dev.azure.com/acme/project/_git/app", "dev.azure.com/acme/project/app"},
		{"file URL", "file:///srv/git/app.git", RemoteLocal},
		{"absolute local path", "/srv/git/app.git", RemoteLocal},
		{"relative local path", "../app", RemoteLocal},
		{"relative local path with a colon", "./a:b", RemoteLocal},
		{"windows path, backslashes", `C:\src\app`, RemoteLocal},
		{"windows path, slashes", "C:/src/app", RemoteLocal},
		{"empty", "", RemoteLocal},
		{"unknown scheme", "ftp://example.com/acme/app", RemoteLocal},
		{"dot segments", "https://github.com/acme/app/../../other/repo", RemoteLocal},
		{"query", "https://example.com/acme/app?ref=x", RemoteLocal},
		{"IPv6 host", "ssh://git@[::1]:2222/acme/app", RemoteLocal},
		{"one trailing dot of the host", "https://GitHub.com./Acme/App.git", "github.com/acme/app"},
		{"trailing dot of the host, scp-like", "git@github.com.:Acme/App.git", "github.com/acme/app"},
		{"trailing dot of the host before a port", "ssh://git@example.com.:2222/acme/app", "example.com:2222/acme/app"},
		{"host of dots", "https://../acme/app", RemoteLocal},
		{"host with an empty label", "https://example..com/acme/app", RemoteLocal},
		{"host with an underscore", "https://git_host.example.com/acme/app", RemoteLocal},
		{"host outside ASCII", "https://ex\u00e4mple.com/acme/app", RemoteLocal},
		{"host of a single label", "git@gitserver:acme/app.git", "gitserver/acme/app"},
		{"no path", "https://example.com/", RemoteLocal},
		{"percent-encoded space, which repo.remote cannot hold", "https://dev.azure.com/acme/My%20Project/_git/app", RemoteLocal},
		{"percent-encoded letters and marks", "https://example.com/%41cme/my%2Dapp%2Egit", "example.com/Acme/my-app"},
		{"percent-encoded user segment", "ssh://git@example.com/%7Ealice/app.git", "example.com/app"},
		{"percent-encoded path, azure devops", "https://dev.azure.com/acme/My%2DProject/_git/app", "dev.azure.com/acme/my-project/app"},
		{"percent-encoded slash", "https://example.com/acme%2Fapp", RemoteLocal},
		{"percent-encoded slash, lower case", "https://example.com/acme/x%2fapp", RemoteLocal},
		{"percent-encoded dot segments", "https://example.com/acme/%2E%2E/other", RemoteLocal},
		{"percent sign encoded twice", "https://example.com/acme/%252Dapp", RemoteLocal},
		{"broken percent escape", "https://example.com/acme/app%2", RemoteLocal},
		{"scp-like path is not percent-decoded", "git@example.com:acme/my%2Dapp.git", RemoteLocal},
		{"port that is not a number", "https://example.com:http/acme/app", RemoteLocal},
		{"longer than the cap", "https://example.com/acme/" + strings.Repeat("a", maxRemoteBytes), RemoteLocal},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := normaliseRemote(tt.url); got != tt.want {
				t.Fatalf("got %s, want %s", show(Repo{Remote: got}), show(Repo{Remote: tt.want}))
			}
		})
	}
}

// TestCredentialNeverLeaks: whatever the form of a remote URL that carries userinfo, the
// identity holds neither the credential nor any userinfo. The failure message names the case
// and never the URL or the result.
func TestCredentialNeverLeaks(t *testing.T) {
	urls := map[string]string{
		"https":                 "https://" + credential + "github.com/acme/app",
		"http with a port":      "http://" + credential + "example.com:8080/acme/app",
		"ssh":                   "ssh://" + credential + "example.com/acme/app.git",
		"scp-like":              credential + "github.com:acme/app.git",
		"no host":               "https://" + credential,
		"host with a space":     "https://" + credential + "exa mple.com/acme/app",
		"in the path":           "https://example.com/acme/" + credential + "app",
		"encoded in the path":   "https://example.com/acme/token%3Ax%40app",
		"two at signs":          "https://alice@" + credential + "example.com/acme/app",
		"slash in the userinfo": "https://token:x/y@example.com/acme/app",
		"unknown scheme":        "ftp://" + credential + "example.com/acme/app",
		"local path":            credential + "/srv/git/app",
		"azure devops":          "https://" + credential + "dev.azure.com/acme/project/_git/app",
	}

	for name, u := range urls {
		if leaks(Repo{Remote: normaliseRemote(u)}) {
			t.Errorf("%s: the identity carries userinfo of the remote URL", name)
		}

		cfg := parseGitConfig([]byte("[url \"" + u + "\"]\n\tinsteadOf = short:\n[remote \"origin\"]\n\turl = short:\n"))
		if leaks(Repo{Remote: normaliseRemote(cfg.remoteURL())}) {
			t.Errorf("%s, through insteadOf: the identity carries userinfo of the remote URL", name)
		}
	}

	// The same through a repository on disk.
	if got := RepoIdentity(filepath.Join(copyRepos(t), "https-credentials")); leaks(got) || got.Remote != "github.com/acme/app" {
		t.Errorf("fixture https-credentials: got %s", show(got))
	}
}

// TestParseGitConfig covers the minimal INI reader: the URL of the chosen remote, after the
// insteadOf rewrite and before normalisation.
func TestParseGitConfig(t *testing.T) {
	tests := []struct {
		name   string
		config string
		want   string
	}{
		{"empty", "", ""},
		{"no remote", "[core]\n\tbare = false\n", ""},
		{"plain", "[remote \"origin\"]\n\turl = https://example.com/acme/app.git\n", "https://example.com/acme/app.git"},
		{"names are case-insensitive", "[REMOTE \"origin\"]\n\tURL = https://example.com/acme/app.git\n", "https://example.com/acme/app.git"},
		{"remote names are case-sensitive", "[remote \"Origin\"]\n\turl = one:a/b\n[remote \"origin\"]\n\turl = two:a/b\n", "two:a/b"},
		{"key on the header line", "[remote \"origin\"] url = https://example.com/acme/app.git\n", "https://example.com/acme/app.git"},
		{"CRLF", "[remote \"origin\"]\r\n\turl = https://example.com/acme/app.git\r\n", "https://example.com/acme/app.git"},
		{"byte order mark", "\ufeff[remote \"origin\"]\n\turl = one:a/b\n", "one:a/b"},
		{"comments", "# c\n; c\n[remote \"origin\"] ; c\n\turl = one:a/b # c\n", "one:a/b"},
		{"quoted value keeps the comment characters", "[remote \"origin\"]\n\turl = \"one:a/b#c;d\"  \n", "one:a/b#c;d"},
		{"escapes", "[remote \"origin\"]\n\turl = one:a\\\\b\\\"c\n", "one:a\\b\"c"},
		{"continuation line", "[remote \"origin\"]\n\turl = one:a/\\\nb\n", "one:a/b"},
		{"escaped subsection", "[remote \"a\\\"b\"]\n\turl = one:a/b\n", "one:a/b"},
		{"dotted section", "[remote \"other\"]\n\turl = two:a/b\n[Remote.Origin]\n\turl = one:a/b\n", "one:a/b"},
		{"the first url of a remote", "[remote \"origin\"]\n\turl = one:a/b\n\turl = two:a/b\n", "one:a/b"},
		{"an empty url resets the list", "[remote \"origin\"]\n\turl = one:a/b\n\turl =\n\turl = two:a/b\n", "two:a/b"},
		{"an empty url at the end leaves none", "[remote \"origin\"]\n\turl = one:a/b\n\turl =\n", ""},
		{"pushurl is not the identity", "[remote \"origin\"]\n\tpushurl = two:a/b\n\turl = one:a/b\n", "one:a/b"},
		{"a remote without url", "[remote \"origin\"]\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[remote \"b\"]\n\turl = two:a/b\n", ""},
		{"a section split in two", "[remote \"origin\"]\n\tfetch = x\n[core]\n\tbare = false\n[remote \"origin\"]\n\turl = one:a/b\n", "one:a/b"},
		{"origin wins", "[remote \"a\"]\n\turl = one:a/b\n[remote \"origin\"]\n\turl = two:a/b\n", "two:a/b"},
		{"first in file order", "[remote \"b\"]\n\turl = one:a/b\n[remote \"a\"]\n\turl = two:a/b\n", "one:a/b"},
		{"insteadOf", "[url \"https://example.com/\"]\n\tinsteadOf = ex:\n[remote \"origin\"]\n\turl = ex:acme/app\n", "https://example.com/acme/app"},
		{
			"insteadOf, longest prefix first",
			"[url \"https://short.example.com/\"]\n\tinsteadOf = ex:\n[url \"https://long.example.com/\"]\n\tinsteadOf = ex:acme/\n\tinsteadOf = e\n[remote \"origin\"]\n\turl = ex:acme/app\n",
			"https://long.example.com/app",
		},
		{"pushInsteadOf is not applied", "[url \"https://example.com/\"]\n\tpushInsteadOf = ex:\n[remote \"origin\"]\n\turl = ex:acme/app\n", "ex:acme/app"},
		{"a broken header hides its keys", "[remote \"origin\n\turl = one:a/b\n[remote \"b\"]\n\turl = two:a/b\n", "two:a/b"},
		{"a key without a value", "[remote \"origin\"]\n\tprune\n\turl = one:a/b\n", "one:a/b"},
		{"no final newline", "[remote \"origin\"]\n\turl = one:a/b", "one:a/b"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := parseGitConfig([]byte(tt.config)).remoteURL(); got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}

// writeFiles writes files (path below dir → content) and returns dir.
func writeFiles(t testing.TB, dir string, files map[string]string) string {
	t.Helper()

	for name, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	return dir
}

// TestRepoIdentityWithoutAUsableRemote: inside a repository whose remote cannot be read, the
// identity is <local> with the root, never <none> and never a guessed remote.
func TestRepoIdentityWithoutAUsableRemote(t *testing.T) {
	const head = "ref: refs/heads/main\n"

	origin := "[remote \"origin\"]\n\turl = https://example.com/acme/app.git\n"

	tests := []struct {
		name   string
		files  map[string]string
		branch string
	}{
		{"config one byte above the cap", map[string]string{".git/HEAD": head, ".git/config": configOfSize(t, origin, cardConfigCap+1)}, "main"},
		{"no config", map[string]string{".git/HEAD": head}, "main"},
		{"include is not followed", map[string]string{".git/HEAD": head, ".git/config": "[include]\n\tpath = extra\n", ".git/extra": origin}, "main"},
		{".git file without gitdir", map[string]string{".git": "not a git file\n"}, ""},
		{".git file to a missing directory", map[string]string{".git": "gitdir: ../missing\n"}, ""},
		{"branch above the cap", map[string]string{".git/HEAD": "ref: refs/heads/" + strings.Repeat("b", maxBranchBytes+1) + "\n"}, ""},
		{"branch with a control character", map[string]string{".git/HEAD": "ref: refs/heads/a\x1bb\n"}, ""},
		{"HEAD of a reftable repository", map[string]string{".git/HEAD": "ref: refs/heads/.invalid\n"}, ""},
		{"HEAD of another kind", map[string]string{".git/HEAD": "ref: refs/remotes/origin/main\n"}, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := writeFiles(t, fixtureRoot(t), tt.files)
			want := Repo{Remote: RemoteLocal, Root: slashedRoot(dir), Branch: tt.branch}

			if got := RepoIdentity(dir); got != want {
				t.Fatalf("RepoIdentity:\n got %s\nwant %s", show(got), show(want))
			}
		})
	}
}

// cardConfigCap is the config cap of the card, written out so that a changed
// maxGitConfigBytes fails the boundary tests.
const cardConfigCap = 256 << 10

// configOfSize returns config padded with comment lines to exactly size bytes.
func configOfSize(t *testing.T, config string, size int) string {
	t.Helper()

	padding := size - len(config)
	if padding < 1 {
		t.Fatalf("config of %d bytes does not fit in %d", len(config), size)
	}

	out := config + strings.Repeat("# padding\n", padding/10) + strings.Repeat("#", padding%10)
	if len(out) != size {
		t.Fatalf("padded config has %d bytes, want %d", len(out), size)
	}

	return out
}

// TestRepoIdentityReadsAConfigAtTheCap: a config of exactly 256 KiB (the card's cap) is
// read and yields its remote; one byte more is refused (TestRepoIdentityWithoutAUsableRemote).
func TestRepoIdentityReadsAConfigAtTheCap(t *testing.T) {
	origin := "[remote \"origin\"]\n\turl = https://example.com/acme/app.git\n"

	dir := writeFiles(t, fixtureRoot(t), map[string]string{
		".git/HEAD":   "ref: refs/heads/main\n",
		".git/config": configOfSize(t, origin, cardConfigCap),
	})
	want := Repo{Remote: "example.com/acme/app", Root: slashedRoot(dir), Branch: "main"}

	if got := RepoIdentity(dir); got != want {
		t.Fatalf("RepoIdentity:\n got %s\nwant %s", show(got), show(want))
	}
}

// TestRepoIdentityWalksUpAtMost64Levels: .git is found 64 levels above cwd and not 65.
func TestRepoIdentityWalksUpAtMost64Levels(t *testing.T) {
	root := writeFiles(t, fixtureRoot(t), map[string]string{
		".git/HEAD":   "ref: refs/heads/main\n",
		".git/config": "[remote \"origin\"]\n\turl = https://example.com/acme/app.git\n",
	})

	at64 := filepath.Join(root, strings.Repeat("d/", 64))
	at65 := filepath.Join(at64, "d")

	if err := os.MkdirAll(at65, 0o750); err != nil {
		t.Fatal(err)
	}

	if got := RepoIdentity(at64); got.Remote != "example.com/acme/app" || got.Root != slashedRoot(root) {
		t.Errorf("64 levels below the root: got %s", show(got))
	}

	if got, want := RepoIdentity(at65), (Repo{Remote: RemoteNone}); got != want {
		t.Errorf("65 levels below the root: got %s, want %s", show(got), show(want))
	}
}

// TestRepoIdentityRefusesARelativeDirectory: a cwd that is not absolute names no repository.
func TestRepoIdentityRefusesARelativeDirectory(t *testing.T) {
	for _, cwd := range []string{"", ".", "testdata/repos"} {
		if got, want := RepoIdentity(cwd), (Repo{Remote: RemoteNone}); got != want {
			t.Errorf("cwd %q: got %s, want %s", cwd, show(got), show(want))
		}
	}
}

// TestRepoIdentityIsCachedPerProcess: the second call for a directory does not read the
// repository again.
func TestRepoIdentityIsCachedPerProcess(t *testing.T) {
	dir := writeFiles(t, fixtureRoot(t), map[string]string{
		".git/HEAD":   "ref: refs/heads/main\n",
		".git/config": "[remote \"origin\"]\n\turl = https://example.com/acme/one.git\n",
	})

	first := RepoIdentity(dir)
	if first.Remote != "example.com/acme/one" {
		t.Fatalf("first call: got %s", show(first))
	}

	writeFiles(t, dir, map[string]string{".git/config": "[remote \"origin\"]\n\turl = https://example.com/acme/two.git\n"})

	if got := RepoIdentity(dir + string(filepath.Separator)); got != first {
		t.Errorf("second call: got %s, want the cached %s", show(got), show(first))
	}

	if got := repoIdentity(dir); got.Remote != "example.com/acme/two" {
		t.Errorf("uncached read: got %s", show(got))
	}
}

// TestRepoIdentityCacheIsBounded: a full cache still answers for a new directory, keeps what
// it holds and does not grow.
func TestRepoIdentityCacheIsBounded(t *testing.T) {
	dir := writeFiles(t, fixtureRoot(t), map[string]string{
		".git/HEAD":   "ref: refs/heads/main\n",
		".git/config": "[remote \"origin\"]\n\turl = https://example.com/acme/one.git\n",
	})

	var c repoIdentities

	for i := range maxCachedRepos + 1 {
		if got := c.get(filepath.Join(dir, strconv.Itoa(i))); got.Remote != "example.com/acme/one" {
			t.Fatalf("directory %d: got %s", i, show(got))
		}
	}

	if len(c.byDir) != maxCachedRepos {
		t.Errorf("the cache holds %d directories, want %d", len(c.byDir), maxCachedRepos)
	}

	writeFiles(t, dir, map[string]string{".git/config": "[remote \"origin\"]\n\turl = https://example.com/acme/two.git\n"})

	if got := c.get(filepath.Join(dir, "0")); got.Remote != "example.com/acme/one" {
		t.Errorf("a cached directory: got %s", show(got))
	}

	if got := c.get(filepath.Join(dir, strconv.Itoa(maxCachedRepos))); got.Remote != "example.com/acme/two" {
		t.Errorf("a directory above the bound: got %s", show(got))
	}
}

// TestRepoIdentityConcurrentCalls: concurrent first calls for one directory all return its
// identity; the race detector checks the cache.
func TestRepoIdentityConcurrentCalls(t *testing.T) {
	dir := writeFiles(t, fixtureRoot(t), map[string]string{
		".git/HEAD":   "ref: refs/heads/main\n",
		".git/config": "[remote \"origin\"]\n\turl = https://example.com/acme/app.git\n",
	})
	want := Repo{Remote: "example.com/acme/app", Root: slashedRoot(dir), Branch: "main"}

	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			if got := RepoIdentity(dir); got != want {
				t.Errorf("RepoIdentity:\n got %s\nwant %s", show(got), show(want))
			}
		})
	}

	wg.Wait()
}

// BenchmarkRepoIdentity is the cost of a first call in the root of a repository: the uncached
// read of HEAD, commondir and config.
func BenchmarkRepoIdentity(b *testing.B) {
	dir := writeFiles(b, b.TempDir(), map[string]string{
		".git/HEAD":   "ref: refs/heads/main\n",
		".git/config": "[core]\n\tbare = false\n[remote \"origin\"]\n\turl = https://example.com/acme/app.git\n",
	})

	for b.Loop() {
		if got := repoIdentity(dir); got.Remote != "example.com/acme/app" {
			b.Fatalf("got %s", show(got))
		}
	}
}

// TestRepoIdentityFollowsUnusualGitFiles: a .git file with CRLF line ends, an absolute path in
// commondir and a .git that is a symbolic link lead to the same repository as the plain forms.
func TestRepoIdentityFollowsUnusualGitFiles(t *testing.T) {
	base := writeFiles(t, fixtureRoot(t), map[string]string{
		"main/.git/HEAD":              "ref: refs/heads/main\n",
		"main/.git/config":            "[remote \"origin\"]\n\turl = https://example.com/acme/app.git\n",
		"main/.git/worktrees/wt/HEAD": "ref: refs/heads/task\r\n",
		"wt/.git":                     "gitdir: ../main/.git/worktrees/wt\r\n",
		"link/README":                 "",
	})
	writeFiles(t, base, map[string]string{
		"main/.git/worktrees/wt/commondir": filepath.Join(base, "main", ".git") + "\r\n",
	})
	mustSymlink(t, filepath.Join(base, "main", ".git"), filepath.Join(base, "link", ".git"))

	for dir, branch := range map[string]string{"wt": "task", "link": "main"} {
		want := Repo{Remote: "example.com/acme/app", Root: slashedRoot(filepath.Join(base, dir)), Branch: branch}

		if got := RepoIdentity(filepath.Join(base, dir)); got != want {
			t.Errorf("%s:\n got %s\nwant %s", dir, show(got), show(want))
		}
	}
}

// TestRepoIdentityFollowsLinksInCwd: the walk starts in the directory that cwd leads to, as git
// does, so a link inside one repository to a directory of another names the other one, and Root
// holds no link. A cwd whose links cannot be resolved names no repository.
func TestRepoIdentityFollowsLinksInCwd(t *testing.T) {
	base := writeFiles(t, fixtureRoot(t), map[string]string{
		"outer/.git/HEAD":     "ref: refs/heads/outer\n",
		"outer/.git/config":   "[remote \"origin\"]\n\turl = https://example.com/acme/outer.git\n",
		"inner/.git/HEAD":     "ref: refs/heads/inner\n",
		"inner/.git/config":   "[remote \"origin\"]\n\turl = https://example.com/acme/inner.git\n",
		"inner/src/README":    "",
		"outer/[x] $y/README": "",
	})
	mustSymlink(t, "../inner/src", filepath.Join(base, "outer", "link"))
	mustSymlink(t, filepath.Join(base, "inner"), filepath.Join(base, "alias"))
	mustSymlink(t, "loop", filepath.Join(base, "outer", "loop"))

	inner := Repo{Remote: "example.com/acme/inner", Root: slashedRoot(filepath.Join(base, "inner")), Branch: "inner"}
	outer := Repo{Remote: "example.com/acme/outer", Root: slashedRoot(filepath.Join(base, "outer")), Branch: "outer"}

	for cwd, want := range map[string]Repo{
		"outer/link":         inner,
		"outer/link/missing": inner,
		"alias":              inner,
		"outer/[x] $y":       outer,
		"outer/loop":         {Remote: RemoteNone},
	} {
		if got := RepoIdentity(filepath.Join(base, cwd)); got != want {
			t.Errorf("%s:\n got %s\nwant %s", cwd, show(got), show(want))
		}
	}
}

// TestRepoIdentityStopsAtTheFirstDotGit: the walk ends at the first .git (guard-classification
// §5 step 1), also when it is an empty directory, which git skips. The identity is then <local>
// and never the one of the repository around it.
func TestRepoIdentityStopsAtTheFirstDotGit(t *testing.T) {
	base := writeFiles(t, fixtureRoot(t), map[string]string{
		".git/HEAD":   "ref: refs/heads/main\n",
		".git/config": "[remote \"origin\"]\n\turl = https://example.com/acme/app.git\n",
	})
	mustMkdir(t, filepath.Join(base, "sub", ".git"))

	want := Repo{Remote: RemoteLocal, Root: slashedRoot(filepath.Join(base, "sub"))}
	if got := RepoIdentity(filepath.Join(base, "sub")); got != want {
		t.Errorf("RepoIdentity:\n got %s\nwant %s", show(got), show(want))
	}
}

// FuzzGitConfig: the INI reader never panics on any config, and the identity that follows
// from it is always <local> or a remote that secruna.action/v1 accepts, without userinfo.
func FuzzGitConfig(f *testing.F) {
	src := os.DirFS("testdata/repos")

	err := fs.WalkDir(src, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() != "config" {
			return err
		}

		data, err := fs.ReadFile(src, p)
		if err == nil {
			f.Add(data)
		}

		return err
	})
	if err != nil {
		f.Fatalf("read the fixture configs: %v", err)
	}

	for _, seed := range []string{
		"", "[", "[remote", "[remote \"", "[remote \"origin\"", "[remote \"origin\"]", "[remote \"a\\", "[url \"\"]\ninsteadOf=\n",
		"[remote \"origin\"]\nurl = \"unterminated\n", "[remote \"origin\"]\nurl = a\\", "[remote \"origin\"]\nurl = a\\\r\nb",
		"[remote \"origin\"]\nurl\n=\n", "=x\n[remote \"origin\"]url=https://" + credential + "example.com/a/b\n",
		"[url \"https://example.com/\"]\ninsteadOf = x\n[remote \"origin\"]\nurl = x\n", "\x00[\x00]\x00=\x00", "[remote.origin]\nurl=a:b\n",
	} {
		f.Add([]byte(seed))
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > maxGitConfigBytes {
			return
		}

		remote := normaliseRemote(parseGitConfig(data).remoteURL())
		if remote == RemoteLocal {
			return
		}

		a := minimal()
		a.Repo = Repo{Remote: remote}

		if remote == RemoteNone || strings.Contains(remote, "@") || Validate(a) != nil {
			t.Fatalf("the identity is not a remote of secruna.action/v1 (%d bytes, value withheld)", len(remote))
		}
	})
}

// TestSlashedRootLowersTheDrive: the repository root takes the abs_path form of the action schema on
// every platform, so a Windows drive letter is lower case and the separators are forward slashes.
func TestSlashedRootLowersTheDrive(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]string{
		"C:/Users/runner/app": "c:/Users/runner/app",
		"d:/work":             "d:/work",
		"/home/alice/app":     "/home/alice/app",
		"//server/share/app":  "//server/share/app",
	} {
		if got := slashedRoot(in); got != want {
			t.Errorf("slashedRoot(%q) = %q, want %q", in, got, want)
		}
	}
}
