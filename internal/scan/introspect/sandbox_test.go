// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package introspect

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"go.yaml.in/yaml/v3"
)

// TestRefusesWithoutRuntime: with neither docker nor podman on PATH, introspection of stdio
// servers refuses with the explanation and starts no program, whatever the inventory holds.
// The fake host is the process-start probe: the package has no other way to start one.
func TestRefusesWithoutRuntime(t *testing.T) {
	t.Parallel()

	servers := []StdioTarget{stdioTarget(t, "docker", "run", "acme/files:1.0"), stdioTarget(t, "node", "./server.js")}
	for _, c := range []struct {
		name    string
		host    *fakeHost
		servers []StdioTarget
	}{
		{"empty PATH", &fakeHost{onPath: map[string]string{}}, servers},
		{"other programs on PATH", &fakeHost{onPath: map[string]string{"node": "/usr/bin/node", "npx": "/usr/bin/npx"}}, servers},
		{"no stdio server", &fakeHost{onPath: map[string]string{}}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			o := stdioOptions(c.host, c.servers...)
			res, err := RunStdio(t.Context(), o)
			if !errors.Is(err, ErrNoRuntime) {
				t.Fatalf("error = %v, want ErrNoRuntime", err)
			}
			if err.Error() != Refusal || !strings.Contains(Refusal, "docker") || !strings.Contains(Refusal, "podman") ||
				!strings.Contains(Refusal, "--allow-exec") {
				t.Errorf("refusal text = %q", err.Error())
			}
			if RefusalExitCode != 2 {
				t.Errorf("exit code of the refusal = %d, want 2", RefusalExitCode)
			}
			if len(c.host.recorded()) != 0 || len(res.Executed) != 0 || len(res.Servers) != 0 {
				t.Errorf("programs started = %v, executed = %v, servers = %+v; want none", c.host.recorded(), res.Executed, res.Servers)
			}
			if diff := cmp.Diff([]string{"docker", "podman"}, c.host.looked); diff != "" {
				t.Errorf("programs looked up (-want +got):\n%s", diff)
			}
		})
	}

	t.Run("no host", func(t *testing.T) {
		t.Parallel()

		o := stdioOptions(&fakeHost{}, servers...)
		o.Host = nil
		if _, err := RunStdio(t.Context(), o); !errors.Is(err, ErrNoRuntime) {
			t.Errorf("error = %v, want ErrNoRuntime", err)
		}
	})
}

// TestRuntimeLookup: docker is preferred, podman is used when it is the only one.
func TestRuntimeLookup(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		onPath map[string]string
		want   string
	}{
		{map[string]string{"docker": "/usr/bin/docker", "podman": "/usr/bin/podman"}, "/usr/bin/docker"},
		{map[string]string{"podman": "/opt/bin/podman"}, "/opt/bin/podman"},
	} {
		h := &fakeHost{onPath: c.onPath}
		if _, err := RunStdio(t.Context(), stdioOptions(h, stdioTarget(t, "docker", "run", "acme/files:1.0"))); err != nil {
			t.Fatalf("RunStdio: %v", err)
		}
		calls := h.recorded()
		if len(calls) != 2 || calls[0][0] != c.want || calls[1][0] != c.want {
			t.Errorf("PATH %v: programs started = %v, want %s twice", c.onPath, calls, c.want)
		}
		// podman passes the proxy variables, and with env_host its whole environment, into a
		// container unless told not to; the docker client adds the proxies of its config.json
		// unless the names are set on the command line.
		podman := strings.HasSuffix(c.want, "podman")
		args := strings.Join(calls[0][1:], " ")
		if podman != strings.HasPrefix(args, "run --http-proxy=false --env-host=false ") ||
			podman == strings.Contains(args, " --env HTTP_PROXY= --env http_proxy=") {
			t.Errorf("PATH %v: arguments = %v", c.onPath, calls)
		}
		if !podman {
			for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "FTP_PROXY", "NO_PROXY", "ALL_PROXY"} {
				for _, n := range []string{name, strings.ToLower(name)} {
					if !strings.Contains(args, " --env "+n+"= ") {
						t.Errorf("PATH %v: %s is not emptied: %v", c.onPath, n, calls)
					}
				}
			}
		}
	}
}

// TestRuntimeOfScannedTree: a docker that PATH finds inside a scanned root is a file the
// repository supplies. It is not started, by its own path or through a link, and podman is not
// taken in its place: RunStdio refuses. A runtime beside the root is used.
func TestRuntimeOfScannedTree(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	root, outside := filepath.Join(base, "repo"), filepath.Join(base, "repo-tools")
	inRepo, trusted := filepath.Join(root, "bin", "docker"), filepath.Join(outside, "docker")
	for _, p := range []string{inRepo, trusted} {
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	type runtimeCase struct {
		name, path, root string
		want             error
	}
	cases := []runtimeCase{
		{"beside the root", trusted, root, nil},
		{"inside the root", inRepo, root, ErrUntrustedRuntime},
		{"inside the root, not clean", outside + "/../repo/bin/docker", root, ErrUntrustedRuntime},
		{"inside a root that does not exist", "/srv/acme/scanned/bin/docker", "/srv/acme/scanned", ErrUntrustedRuntime},
		{"relative path", "bin/docker", root, ErrUntrustedRuntime},
	}
	if runtime.GOOS != "windows" { // creating a link needs a privilege there
		intoRepo, rootLink, outOfRepo := filepath.Join(outside, "link"), filepath.Join(base, "alias"), filepath.Join(root, "docker")
		loop := filepath.Join(outside, "loop")
		for link, target := range map[string]string{intoRepo: inRepo, rootLink: root, outOfRepo: trusted, loop: loop} {
			if err := os.Symlink(target, link); err != nil {
				t.Fatal(err)
			}
		}
		cases = append(
			cases,
			runtimeCase{"link into the root", intoRepo, root, ErrUntrustedRuntime},
			runtimeCase{"link of the root to a program outside", outOfRepo, root, ErrUntrustedRuntime},
			runtimeCase{"root given through a link", inRepo, rootLink, ErrUntrustedRuntime},
			runtimeCase{"link that cannot be resolved", loop, root, ErrUntrustedRuntime},
			runtimeCase{"root that cannot be resolved", trusted, loop, ErrUntrustedRuntime},
		)
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			h := &fakeHost{onPath: map[string]string{"docker": c.path, "podman": "/usr/bin/podman"}}
			o := stdioOptions(h, stdioTarget(t, "docker", "run", "acme/files:1.0"))
			o.Roots = []string{"/srv/acme/other", c.root}
			res, err := RunStdio(t.Context(), o)
			if !errors.Is(err, c.want) {
				t.Fatalf("error = %v, want %v", err, c.want)
			}
			calls := h.recorded()
			if c.want != nil && len(calls)+len(res.Executed)+len(res.Servers) != 0 {
				t.Errorf("programs started = %v, result = %+v; want nothing", calls, res)
			}
			if c.want == nil && (len(calls) != 2 || calls[0][0] != c.path) {
				t.Errorf("programs started = %v, want %s twice", calls, c.path)
			}
		})
	}
}

// TestStdioNeedsRoots: without the scanned roots, or with one that is not absolute, the place of
// the runtime cannot be judged: RunStdio refuses before it looks up or starts anything.
func TestStdioNeedsRoots(t *testing.T) {
	t.Parallel()

	for _, roots := range [][]string{nil, {}, {""}, {"."}, {"/srv/acme/scanned", "repo"}} {
		h := &fakeHost{}
		o := stdioOptions(h, stdioTarget(t, "docker", "run", "acme/files:1.0"))
		o.Roots = roots
		res, err := RunStdio(t.Context(), o)
		if !errors.Is(err, ErrNoRoots) {
			t.Errorf("roots %q: error = %v, want ErrNoRoots", roots, err)
		}
		if len(h.looked)+len(h.recorded())+len(res.Executed)+len(res.Servers) != 0 {
			t.Errorf("roots %q: looked up = %v, started = %v, result = %+v; want nothing", roots, h.looked, h.recorded(), res)
		}
	}
}

// TestStdioNeedsTimer: RunStdio waits for its time limits only through the caller's Timeout;
// without one it refuses before it looks up or starts anything.
func TestStdioNeedsTimer(t *testing.T) {
	t.Parallel()

	h := &fakeHost{}
	o := stdioOptions(h, stdioTarget(t, "docker", "run", "acme/files:1.0"))
	o.Timeout = nil
	res, err := RunStdio(t.Context(), o)
	if !errors.Is(err, ErrNoTimer) {
		t.Fatalf("error = %v, want ErrNoTimer", err)
	}
	if len(h.looked)+len(h.recorded())+len(res.Executed)+len(res.Servers) != 0 {
		t.Errorf("looked up = %v, started = %v, result = %+v; want nothing", h.looked, h.recorded(), res)
	}
}

// TestStdioNeedsBothFlags: without --mcp-introspect or without --allow-exec nothing is looked
// up, started or listed.
func TestStdioNeedsBothFlags(t *testing.T) {
	t.Parallel()

	for _, flags := range [][2]bool{{false, false}, {true, false}, {false, true}} {
		h := &fakeHost{onPath: map[string]string{}}
		o := stdioOptions(h, stdioTarget(t, "docker", "run", "acme/files:1.0"))
		o.Enabled, o.AllowExec = flags[0], flags[1]
		res, err := RunStdio(t.Context(), o)
		if err != nil || len(res.Servers)+len(res.Executed)+len(res.Diagnostics)+len(h.looked)+len(h.recorded()) != 0 {
			t.Errorf("flags %v: error = %v, result = %+v, looked up = %v, started = %v", flags, err, res, h.looked, h.recorded())
		}
	}
}

// TestImageList: every entry of the shipped list names a launcher this package knows, and an
// entry gives an image only when the reference carries a sha256 digest. An entry without one
// is read as "no image": the launcher is then unavailable.
func TestImageList(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../../../rules/data/introspect_images.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var list struct {
		Entries []struct {
			Value string `yaml:"value"`
		} `yaml:"entries"`
	}
	if err := yaml.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	launchers := []string{"npx", "pnpm-dlx", "yarn-dlx", "bunx", "uvx", "pipx-run", "dnx"}
	pinned := regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)
	seen := map[string]bool{}
	var values []string
	for _, e := range list.Entries {
		launcher, image, ok := strings.Cut(e.Value, " ")
		if !ok || seen[launcher] || image == "" || strings.Contains(image, " ") {
			t.Errorf("entry %q is not one launcher and one image", e.Value)
		}
		seen[launcher] = true
		values = append(values, e.Value)
		if got := pinnedImages(values)[launcher]; (got != "") != pinned.MatchString(image) || got != "" && got != image {
			t.Errorf("entry %q: image = %q", e.Value, got)
		}
	}
	for _, l := range launchers {
		if !seen[l] {
			t.Errorf("no entry for launcher %s", l)
		}
		delete(seen, l)
	}
	if len(seen) != 0 {
		t.Errorf("entries for unknown launchers: %v", seen)
	}

	got := pinnedImages([]string{"npx " + pinnedNode, "uvx docker.io/acme/uv:1", "uvx", "dnx -x@sha256:" + strings.Repeat("0", 64), "bunx a b"})
	if diff := cmp.Diff(map[string]string{"npx": pinnedNode}, got); diff != "" {
		t.Errorf("pinned images (-want +got):\n%s", diff)
	}
}
