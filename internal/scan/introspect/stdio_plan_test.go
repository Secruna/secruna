// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package introspect

import (
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// TestStdioLauncherCommands: the command line of every package launcher inside its image. The
// digests are made up and no image is started: this pins what is passed, not that an image
// understands it.
func TestStdioLauncherCommands(t *testing.T) {
	t.Parallel()

	var images []string
	for _, l := range []string{"npx", "pnpm-dlx", "yarn-dlx", "bunx", "uvx", "pipx-run", "dnx"} {
		images = append(images, l+" "+pinnedNode)
	}
	for _, c := range []struct {
		name   string
		target StdioTarget
		want   []string
	}{
		{
			"npx", stdioTarget(t, "npx", "-y", "@acme/server@1.2.3", "--verbose"),
			[]string{"npx", "--yes", "@acme/server@1.2.3", "--verbose"},
		},
		{
			"npx with a URL as an option value", stdioTarget(t, "npx", "-y", "@acme/server", "--url=https://api.example.com/v1"),
			[]string{"npx", "--yes", "@acme/server", "--url=https://api.example.com/v1"},
		},
		{
			"pnpm dlx", stdioTarget(t, "pnpm", "dlx", "@acme/server@1.2.3", "--verbose"),
			[]string{"pnpm", "dlx", "@acme/server@1.2.3", "--verbose"},
		},
		{
			"yarn dlx", stdioTarget(t, "yarn", "dlx", "-q", "@acme/server@1.2.3", "--verbose"),
			[]string{"yarn", "dlx", "@acme/server@1.2.3", "--verbose"},
		},
		{"bunx", stdioTarget(t, "bunx", "@acme/server", "--verbose"), []string{"bunx", "@acme/server", "--verbose"}},
		{
			"pipx run uses uvx", stdioTarget(t, "pipx", "run", "acme-server==2.0.0", "--verbose"),
			[]string{"uvx", "acme-server==2.0.0", "--verbose"},
		},
		{"uvx with a version range", stdioTarget(t, "uvx", "acme-server>=2,<3"), []string{"uvx", "acme-server>=2,<3"}},
		{"uvx with the latest version", stdioTarget(t, "uvx", "acme-server@latest"), []string{"uvx", "acme-server"}},
		{
			"dnx without server arguments", stdioTarget(t, "dnx", "Acme.Server@1.0.0", "--yes"),
			[]string{"dnx", "--yes", "acme.server@1.0.0"},
		},
		{
			// dnx reads options of its own after the package too, up to "--"
			"dnx keeps server arguments apart from its own options",
			stdioTarget(t, "dnx", "Acme.Server@1.0.0", "--", "--source", "local"),
			[]string{"dnx", "--yes", "acme.server@1.0.0", "--", "--source", "local"},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			h := &fakeHost{}
			o := stdioOptions(h, c.target)
			o.Network, o.Images = "bridge", images
			res, err := RunStdio(t.Context(), o)
			if err != nil {
				t.Fatalf("RunStdio: %v", err)
			}
			if diff := cmp.Diff([][]string{wantRun("bridge", pinnedNode, c.want...), wantKill}, h.recorded()); diff != "" {
				t.Errorf("programs started (-want +got):\n%s\ndiagnostics = %+v", diff, res.Diagnostics)
			}
		})
	}
}

// TestHostPath: which arguments count as a path of the host, for a package launcher and for a
// container of the server's own image, where a path is one of the image. A bare relative name
// cannot be told from any other word and is not one.
func TestHostPath(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		arg           string
		launcher, own bool
	}{
		{"/srv/data", true, false},
		{"./data", true, false},
		{"..", true, false},
		{"--dir=.", true, false},
		{"--dir:/srv", true, false},
		{"--dir://srv", true, false},
		{"-d/srv/data", true, false},
		{"src:/srv/data:ro", true, false},
		{"--dirs=a,/srv/data", true, false},
		{"--dirs=a;../b", true, false},
		{`{"dir":"/srv/data"}`, true, false},
		{"file:///srv/data", true, false},
		{"--db=FILE:/srv/data", true, false},
		{`C:\data`, true, false},
		{"--dir=c:/data", true, false},
		{`--dir=.\data`, true, false},
		{`..\data`, true, false},
		{`\\files.example.com\share`, true, false},
		{"~", true, true},
		{"~alice/data", true, true},
		{"--dirs=a,~/data", true, true},
		{"--dir=<home>/data", true, true},
		{"x<workspace>", true, true},

		{"", false, false},
		{"-", false, false},
		{"data", false, false},
		{"@acme/server@1.2.3", false, false},
		{"--verbose", false, false},
		{"https://api.example.com/v1", false, false},
		{"--url=https://api.example.com:8443/v1", false, false},
		{"--url:https://api.example.com/v1", false, false},
		{"--db=postgres://db.example.com:5432/acme", false, false},
		{"acme-server@https://example.com/server.whl", false, false},
		{"acme-server>=1,~=1.2", false, false},
		{"--range=1..2", false, false},
		{"--pattern=.*", false, false},
	} {
		if got := hostPath(c.arg, false); got != c.launcher {
			t.Errorf("hostPath(%q) for a package launcher = %v, want %v", c.arg, got, c.launcher)
		}
		if got := hostPath(c.arg, true); got != c.own {
			t.Errorf("hostPath(%q) for the server's own image = %v, want %v", c.arg, got, c.own)
		}
	}
}

// TestStdioRuntimeEndsEarly: the runtime's client ends without an answer, as it does when the
// container name is taken, the image cannot be downloaded or the server crashes. The server is
// "failed", nothing is started a second time, and the kill that finds no container is reported.
func TestStdioRuntimeEndsEarly(t *testing.T) {
	t.Parallel()

	h := &fakeHost{exits: true, killErr: errors.New("no such container")}
	res, err := RunStdio(t.Context(), stdioOptions(h, stdioTarget(t, "docker", "run", "acme/files:1.0")))
	if err != nil || len(res.Servers) != 1 || res.Servers[0].Status != StatusFailed || res.Servers[0].Reason != DetailProtocol {
		t.Fatalf("RunStdio: %v, servers = %+v", err, res.Servers)
	}
	want := []Diagnostic{
		{Code: CodeFailed, Class: "warning", Server: "local", Detail: DetailProtocol},
		{Code: CodeFailed, Class: "warning", Server: "local", Detail: DetailKillFailed},
	}
	if diff := cmp.Diff(want, res.Diagnostics); diff != "" {
		t.Errorf("diagnostics (-want +got):\n%s", diff)
	}
	if calls := h.recorded(); len(calls) != 2 || !cmp.Equal(calls[1], wantKill) {
		t.Errorf("programs started = %v, want one run and one kill", calls)
	}
}

// TestStdioContainerNames: without NewID every container gets a random name of its own, and
// the kill names the container that was started.
func TestStdioContainerNames(t *testing.T) {
	t.Parallel()

	h := &fakeHost{}
	target := stdioTarget(t, "docker", "run", "acme/files:1.0")
	o := stdioOptions(h, target, target)
	o.NewID = nil
	if _, err := RunStdio(t.Context(), o); err != nil {
		t.Fatalf("RunStdio: %v", err)
	}
	calls := h.recorded()
	if len(calls) != 4 {
		t.Fatalf("programs started = %v, want two runs and two kills", calls)
	}
	random := regexp.MustCompile(`^secruna-introspect-[0-9a-f]{16}$`)
	var names []string
	for i := 0; i < len(calls); i += 2 {
		name := calls[i][slices.Index(calls[i], "--name")+1]
		if !random.MatchString(name) {
			t.Errorf("container name = %q", name)
		}
		if diff := cmp.Diff([]string{"/usr/bin/docker", "kill", name}, calls[i+1]); diff != "" {
			t.Errorf("kill (-want +got):\n%s", diff)
		}
		names = append(names, name)
	}
	if names[0] == names[1] {
		t.Errorf("two containers have the name %s", names[0])
	}
}

// TestPlanHostileInput: whatever a launch object holds, it is either refused with a detail and
// nothing else, or planned as the server's own arguments, unchanged, after the launcher and one
// package word in an image of the list, or in the server's own image without a network.
func TestPlanHostileInput(t *testing.T) {
	t.Parallel()

	words := []string{
		"", "-", "--", "-v", "--privileged", "--volume=/:/host", "~", "~/x", "/", ".", "..", "../x", `C:\x`, "file:///x", "a=/x", "--d:/x",
		"<home>/x", "<workspace>", "<redacted>", "@", "a", "a@", "@a/b@1", "a@beta", "a@>=1", "a==1", "a @ https://example.com/x", "a/b:1",
		"\x00", "\n", "é", "$(id)", strings.Repeat("a", 4096),
	}
	images := map[string]string{}
	commands := []string{"docker-run", "podman-run", "node", ""}
	for _, l := range []string{"npx", "pnpm-dlx", "yarn-dlx", "bunx", "uvx", "pipx-run", "dnx"} {
		images[l] = pinnedNode
		commands = append(commands, l)
	}
	planned := 0
	for _, cmd := range commands {
		for _, eco := range []string{"", "npm:", "npm-file:", "npm-url:", "pypi:", "nuget:", "oci:"} {
			for _, w := range words {
				for _, a := range words {
					raw, err := json.Marshal(launchObject{T: "stdio", Cmd: cmd, Pkg: eco + w, Args: []string{a}})
					if err != nil {
						t.Fatal(err)
					}
					planned += checkPlan(t, raw, images)
				}
			}
		}
	}
	if planned == 0 {
		t.Error("no launch was planned: the property was not exercised")
	}
	for _, raw := range []string{"", "null", "[]", `{"t":"stdio"}`, `{"t":"stdio","cmd":"npx","args":"x"}`, `{"t":"stdio","cmd":["npx"]}`} {
		if checkPlan(t, []byte(raw), images) != 0 {
			t.Errorf("%q was planned", raw)
		}
	}
}

// checkPlan checks the property of TestPlanHostileInput for one launch object, with and without
// the bridge network, and returns how often it was planned.
func checkPlan(t *testing.T, canonical []byte, images map[string]string) int {
	t.Helper()

	planned := 0
	for _, bridge := range []bool{false, true} {
		image, command, network, detail := plan(canonical, images, bridge)
		if detail != "" {
			if image != "" || command != nil || network != "" {
				t.Errorf("%.200q: refused (%s) and planned %q %q %q", canonical, detail, image, command, network)
			}

			continue
		}
		planned++
		var o launchObject
		if err := json.Unmarshal(canonical, &o); err != nil {
			t.Errorf("%.200q: planned although it cannot be read", canonical)

			continue
		}
		own := o.Cmd == "docker-run" || o.Cmd == "podman-run"
		head := len(command) - len(o.Args) // the launcher's words and the package
		switch {
		case head < 0 || !slices.Equal(command[head:], o.Args):
			t.Errorf("%.200q: command = %.200q, want it to end with the server's arguments", canonical, command)
		case own && (network != "none" || !imageRef(image) || head != 0),
			!own && (network != "bridge" || !bridge || image != images[o.Cmd] || head < 2 || head > 4):
			t.Errorf("%.200q: planned %q %.200q %q", canonical, image, command, network)
		}
		for _, w := range command {
			if strings.Contains(w, "<redacted>") || strings.Contains(w, "<home>") || strings.Contains(w, "<workspace>") {
				t.Errorf("%.200q: command = %.200q", canonical, command)
			}
		}
	}

	return planned
}
