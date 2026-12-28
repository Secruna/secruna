// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package mcpid

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"unicode"
)

// TestLaunchers pins, per launcher of scan-engine §8.2 step 5, that neutral options are
// dropped, value options consume the next token or are written --opt=value, "--" ends the
// launcher options, and the package coordinate and pinned follow the coordinate table. The
// expected bytes were computed with docs/examples/mcpid/mcpid_ref.py.
func TestLaunchers(t *testing.T) {
	t.Parallel()
	ctx := Context{Home: "/home/alice", Workspace: `C:\Users\dev\src\app`}
	for _, tc := range []struct {
		name, cmd string
		args      []string
		want      string
		pinned    string
	}{
		{"pnpm dlx neutral and value", "pnpm", []string{"dlx", "-s", "--reporter=silent", "--registry", "https://r.example.com", "@Acme/X@1.0.0", "--flag"}, `{"args":["--flag"],"cmd":"pnpm-dlx","env_keys":[],"launcher_args":["--registry=https://r.example.com"],"pkg":"npm:@acme/x@1.0.0","t":"stdio"}`, "true"},
		{"pnpm dlx double dash", "pnpm", []string{"dlx", "--silent", "--", "acme@1.0.0", "--silent"}, `{"args":["--silent"],"cmd":"pnpm-dlx","env_keys":[],"pkg":"npm:acme@1.0.0","t":"stdio"}`, "true"},
		{"pnpm dlx package and bin", "pnpm", []string{"dlx", "--package=@acme/tools@^2", "acme-cli", "run"}, `{"args":["run"],"bin":"acme-cli","cmd":"pnpm-dlx","env_keys":[],"pkg":"npm:@acme/tools@^2","t":"stdio"}`, "false"},
		{"yarn dlx bin same as name", "yarn", []string{"dlx", "-q", "-p", "acme-mcp@2.0.0", "acme-mcp", "serve"}, `{"args":["serve"],"cmd":"yarn-dlx","env_keys":[],"pkg":"npm:acme-mcp@2.0.0","t":"stdio"}`, "true"},
		{"yarn dlx bin differs", "yarn", []string{"dlx", "--quiet", "--package", "@acme/tools@2.0.0", "-p", "extra@1", "other-bin"}, `{"args":[],"bin":"other-bin","cmd":"yarn-dlx","env_keys":[],"launcher_args":["--package=npm:extra@1"],"pkg":"npm:@acme/tools@2.0.0","t":"stdio"}`, "true"},
		{"bunx neutral and cwd", "bunx", []string{"--bun", "--silent", "--cwd", "./sub", "acme@latest", "--verbose"}, `{"args":["--verbose"],"cmd":"bunx","env_keys":[],"launcher_args":["--cwd=./sub"],"pkg":"npm:acme@latest","t":"stdio"}`, "false"},
		{"bun x double dash", "bun", []string{"x", "--", "acme@v1.2.3", "-y"}, `{"args":["-y"],"cmd":"bunx","env_keys":[],"pkg":"npm:acme@1.2.3","t":"stdio"}`, "true"},
		{"bunx env-file equals", "bunx", []string{"--env-file=test.vars", "--minimum-release-age", "3d", "https://example.com/a.tgz"}, `{"args":[],"cmd":"bunx","env_keys":[],"launcher_args":["--env-file=test.vars","--minimum-release-age=3d"],"pkg":"npm-url:https://example.com/a.tgz","t":"stdio"}`, "false"},
		{"uvx from with extras", "uvx", []string{"-q", "--python", "3.12", "--with", "httpx", "--from", "Acme_Tool[b,A]==1.0", "acme-tool", "--port", "1"}, `{"args":["--port","1"],"cmd":"uvx","env_keys":[],"launcher_args":["--python=3.12","--with=httpx"],"pkg":"pypi:acme-tool[a,b]@1.0","t":"stdio"}`, "true"},
		{"uvx short python", "uvx", []string{"-p", "3.11", "--offline", "acme-tool@latest"}, `{"args":[],"cmd":"uvx","env_keys":[],"launcher_args":["--python=3.11"],"pkg":"pypi:acme-tool@latest","t":"stdio"}`, "false"},
		{"uv tool run git pinned", "uv", []string{"tool", "run", "--from", "git+https://github.com/acme/x@0123456789abcdef0123456789abcdef01234567", "x-cli"}, `{"args":[],"bin":"x-cli","cmd":"uvx","env_keys":[],"pkg":"pypi-git:git+https://github.com/acme/x@0123456789abcdef0123456789abcdef01234567","t":"stdio"}`, "true"},
		{"uvx double dash", "uvx", []string{"--native-tls", "--", "acme>=1,<2", "-q"}, `{"args":["-q"],"cmd":"uvx","env_keys":[],"pkg":"pypi:acme@>=1,<2","t":"stdio"}`, "false"},
		{"uvx triple equals", "uvx", []string{"--from", "acme===1.0.0+local", "acme"}, `{"args":[],"cmd":"uvx","env_keys":[],"pkg":"pypi:acme@1.0.0+local","t":"stdio"}`, "true"},
		{"uvx wildcard", "uvx", []string{"--from", "acme==1.*", "acme"}, `{"args":[],"cmd":"uvx","env_keys":[],"pkg":"pypi:acme@==1.*","t":"stdio"}`, "false"},
		{"pipx spec wildcard", "pipx", []string{"run", "--no-cache", "--spec", "acme==1.*", "acme-app"}, `{"args":[],"bin":"acme-app","cmd":"pipx-run","env_keys":[],"pkg":"pypi:acme@==1.*","t":"stdio"}`, "false"},
		{"pipx positional", "pipx", []string{"run", "-q", "--python", "python3.12", "acme-app==2.0", "--x"}, `{"args":["--x"],"cmd":"pipx-run","env_keys":[],"launcher_args":["--python=python3.12"],"pkg":"pypi:acme-app@2.0","t":"stdio"}`, "true"},
		{"pipx double dash", "pipx", []string{"run", "--verbose", "--", "Acme.App", "-v"}, `{"args":["-v"],"cmd":"pipx-run","env_keys":[],"pkg":"pypi:acme-app","t":"stdio"}`, "false"},
		{"dnx options after package", "dnx", []string{"--source", "https://nuget.example.com", "Acme.Tool@1.2.3.4", "--yes", "--add-source=https://b.example.com", "-v", "q", "--", "--yes", "x"}, `{"args":["--yes","x"],"cmd":"dnx","env_keys":[],"launcher_args":["--source=https://nuget.example.com","--add-source=https://b.example.com","-v=q"],"pkg":"nuget:acme.tool@1.2.3.4","t":"stdio"}`, "true"},
		{"dotnet tool exec unpinned", "dotnet", []string{"tool", "exec", "Acme.Tool", "-y", "--interactive", "arg"}, `{"args":["arg"],"cmd":"dnx","env_keys":[],"pkg":"nuget:acme.tool","t":"stdio"}`, "false"},
		{"dnx pre-release", "dnx", []string{"Acme@1.0.0-beta.1"}, `{"args":[],"cmd":"dnx","env_keys":[],"pkg":"nuget:acme@1.0.0-beta.1","t":"stdio"}`, "true"},
		{"dnx floating", "dnx", []string{"Acme@1.*"}, `{"args":[],"cmd":"dnx","env_keys":[],"pkg":"nuget:acme@1.*","t":"stdio"}`, "false"},
		{"docker options", "docker", []string{"run", "-it", "-d", "--rm", "--network", "host", "-e", "FOO", "-e", "BAR=baz", "--env=TOKEN=x", "-v", "C:\\Users\\dev\\src\\app:/w", "-w", "/w", "--mount", "type=bind,source=/home/alice/x,target=/x", "--name=srv", "acme/img:1.2", "--api-key", "k"}, `{"args":["--api-key","<redacted>"],"cmd":"docker-run","env_keys":[],"launcher_args":["-d","--network=host","--env=FOO","--env=BAR=<redacted>","--env=TOKEN=<redacted>","--volume=<workspace>:/w","--workdir=/w","--mount=type=bind,source=<home>/x,target=/x","--name=srv"],"pkg":"oci:docker.io/acme/img:1.2","t":"stdio"}`, "false"},
		{"docker combined flags", "docker", []string{"run", "-itd", "-P", "-q", "--init", "--privileged", "ubuntu"}, `{"args":[],"cmd":"docker-run","env_keys":[],"launcher_args":["-d","-P","--privileged"],"pkg":"oci:docker.io/library/ubuntu:latest","t":"stdio"}`, "false"},
		{"podman container run digest", "podman", []string{"container", "run", "--rm", "localhost:5000/team/img@SHA256:" + strings.Repeat("c", 64), "-i"}, `{"args":["-i"],"cmd":"podman-run","env_keys":[],"pkg":"oci:localhost:5000/team/img@sha256:` + strings.Repeat("c", 64) + `","t":"stdio"}`, "true"},
		{"docker registry port tag", "docker", []string{"run", "--interactive", "--tty", "registry.example.com:5000/a/b:v2"}, `{"args":[],"cmd":"docker-run","env_keys":[],"pkg":"oci:registry.example.com:5000/a/b:v2","t":"stdio"}`, "false"},
		{"unknown pnpm exec", "pnpm", []string{"exec", "acme@1.0.0"}, `{"args":["exec","acme@1.0.0"],"cmd":"pnpm","env_keys":[],"t":"stdio"}`, "null"},
		{"unknown docker compose", "docker", []string{"compose", "up"}, `{"args":["compose","up"],"cmd":"docker","env_keys":[],"t":"stdio"}`, "null"},
		{"unknown uv run", "uv", []string{"run", "acme"}, `{"args":["run","acme"],"cmd":"uv","env_keys":[],"t":"stdio"}`, "null"},
		{"unknown bun run", "bun", []string{"run", "x"}, `{"args":["run","x"],"cmd":"bun","env_keys":[],"t":"stdio"}`, "null"},
		{"unknown dotnet tool run", "dotnet", []string{"tool", "run", "x"}, `{"args":["tool","run","x"],"cmd":"dotnet","env_keys":[],"t":"stdio"}`, "null"},
		// yarn-dlx "--", npx in this file, podman --mount src= and value options.
		{"yarn dlx double dash", "yarn", []string{"dlx", "-q", "--", "acme@1.0.0", "-q"}, `{"args":["-q"],"cmd":"yarn-dlx","env_keys":[],"pkg":"npm:acme@1.0.0","t":"stdio"}`, "true"},
		{"npx neutral and value", "npx", []string{"-y", "--registry", "https://r.example.com", "acme@1.0.0", "--x"}, `{"args":["--x"],"cmd":"npx","env_keys":[],"launcher_args":["--registry=https://r.example.com"],"pkg":"npm:acme@1.0.0","t":"stdio"}`, "true"},
		{"npx double dash", "npx", []string{"--yes", "--", "acme@^1", "-y"}, `{"args":["-y"],"cmd":"npx","env_keys":[],"pkg":"npm:acme@^1","t":"stdio"}`, "false"},
		{"npm exec package and bin", "npm", []string{"exec", "--package=acme-tools@1.0.0", "--", "acme-cli", "serve"}, `{"args":["serve"],"bin":"acme-cli","cmd":"npx","env_keys":[],"pkg":"npm:acme-tools@1.0.0","t":"stdio"}`, "true"},
		{"podman mount and value options", "podman", []string{"run", "--rm", "--mount", "type=bind,src=/home/alice/data,dst=/d", "-e", "A=b", "--network=none", "acme/img:2", "x"}, `{"args":["x"],"cmd":"podman-run","env_keys":[],"launcher_args":["--mount=type=bind,src=<home>/data,dst=/d","--env=A=<redacted>","--network=none"],"pkg":"oci:docker.io/acme/img:2","t":"stdio"}`, "false"},
		// shim and system-directory paths of the new launchers.
		{"cmd shim uvx", "cmd", []string{"/C", "uvx", "acme-tool==1.0"}, `{"args":[],"cmd":"uvx","env_keys":[],"pkg":"pypi:acme-tool@1.0","t":"stdio"}`, "true"},
		{"system dir podman container run", "/usr/bin/podman", []string{"container", "run", "acme/img@sha256:" + strings.Repeat("c", 64)}, `{"args":[],"cmd":"podman-run","env_keys":[],"pkg":"oci:docker.io/acme/img@sha256:` + strings.Repeat("c", 64) + `","t":"stdio"}`, "true"},
		// -p is not a pnpm dlx option; the package stays the first positional.
		{"pnpm dlx short p", "pnpm", []string{"dlx", "-p", "acme@1.0.0", "acme-cli"}, `{"args":["acme-cli"],"cmd":"pnpm-dlx","env_keys":[],"launcher_args":["-p"],"pkg":"npm:acme@1.0.0","t":"stdio"}`, "true"},
		// combined short flags are parsed as docker (pflag) does: booleans, then one value flag.
		{"docker combined bool and env", "docker", []string{"run", "-ie", "GITHUB_TOKEN=x", "acme/img:1"}, `{"args":[],"cmd":"docker-run","env_keys":[],"launcher_args":["--env=GITHUB_TOKEN=<redacted>"],"pkg":"oci:docker.io/acme/img:1","t":"stdio"}`, "false"},
		{"docker combined attached value", "docker", []string{"run", "-dieGITHUB_TOKEN=x", "acme/img:1"}, `{"args":[],"cmd":"docker-run","env_keys":[],"launcher_args":["-d","--env=GITHUB_TOKEN=<redacted>"],"pkg":"oci:docker.io/acme/img:1","t":"stdio"}`, "false"},
		{"docker combined volume", "docker", []string{"run", "-itv", "/home/alice/d:/d", "acme/img:1"}, `{"args":[],"cmd":"docker-run","env_keys":[],"launcher_args":["--volume=<home>/d:/d"],"pkg":"oci:docker.io/acme/img:1","t":"stdio"}`, "false"},
		{"docker credential-looking image", "docker", []string{"run", "--rm", "GITHUB_TOKEN=x"}, `{"args":[],"cmd":"docker-run","env_keys":[],"pkg":"oci:docker.io/library/GITHUB_TOKEN=<redacted>:latest","t":"stdio"}`, "false"},
		// uvx path and index values stay as written: only references and credentials are replaced.
		{"uvx with-editable home", "uvx", []string{"--with-editable", "/home/alice/src/../lib", "--with-editable=./plug/", "acme==1.0"}, `{"args":[],"cmd":"uvx","env_keys":[],"launcher_args":["--with-editable=/home/alice/src/../lib","--with-editable=./plug/"],"pkg":"pypi:acme@1.0","t":"stdio"}`, "true"},
		{"uvx with-editable windows", "uvx", []string{"--with-editable", `C:\Users\dev\src\app\plug`, "acme==1.0"}, `{"args":[],"cmd":"uvx","env_keys":[],"launcher_args":["--with-editable=C:\\Users\\dev\\src\\app\\plug"],"pkg":"pypi:acme@1.0","t":"stdio"}`, "true"},
		{"uvx index values", "uvx", []string{"--index", "/home/alice/idx/", "--index-url=https://r.example.com/a/../simple/", "--default-index", `C:\Users\dev\src\app\idx`, "acme==1.0"}, `{"args":[],"cmd":"uvx","env_keys":[],"launcher_args":["--index=/home/alice/idx/","--index-url=https://r.example.com/a/../simple/","--default-index=C:\\Users\\dev\\src\\app\\idx"],"pkg":"pypi:acme@1.0","t":"stdio"}`, "true"},
		{"uvx named and extra index", "uvx", []string{"--extra-index-url", "https://b.example.com/simple", "--index=internal=https://c.example.com/simple", "acme==1.0"}, `{"args":[],"cmd":"uvx","env_keys":[],"launcher_args":["--extra-index-url=https://b.example.com/simple","--index=internal=https://c.example.com/simple"],"pkg":"pypi:acme@1.0","t":"stdio"}`, "true"},
		// container paths are normalised, in either option form and with Windows separators.
		{"podman merged mount src", "podman", []string{"run", "--mount=type=bind,src=/home/alice/x/../y,dst=/d", "acme/img:2"}, `{"args":[],"cmd":"podman-run","env_keys":[],"launcher_args":["--mount=type=bind,src=<home>/y,dst=/d"],"pkg":"oci:docker.io/acme/img:2","t":"stdio"}`, "false"},
		{"podman mount windows src", "podman", []string{"run", "--mount", `type=bind,src=C:\Users\dev\src\app\data,dst=/d`, "acme/img:2"}, `{"args":[],"cmd":"podman-run","env_keys":[],"launcher_args":["--mount=type=bind,src=<workspace>/data,dst=/d"],"pkg":"oci:docker.io/acme/img:2","t":"stdio"}`, "false"},
		{"docker env-file windows workspace", "docker", []string{"run", "--env-file", `C:\Users\dev\src\app\acme.vars`, "acme/img:2"}, `{"args":[],"cmd":"docker-run","env_keys":[],"launcher_args":["--env-file=<workspace>/acme.vars"],"pkg":"oci:docker.io/acme/img:2","t":"stdio"}`, "false"},
		{"podman env-file windows drive", "podman", []string{"run", `--env-file=D:\conf\acme.vars`, "acme/img:2"}, `{"args":[],"cmd":"podman-run","env_keys":[],"launcher_args":["--env-file=d:/conf/acme.vars"],"pkg":"oci:docker.io/acme/img:2","t":"stdio"}`, "false"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := LaunchID(Entry{Command: tc.cmd, Args: tc.args}, ctx)
			if err != nil {
				t.Fatalf("LaunchID: %v", err)
			}
			if string(got.Canonical) != tc.want {
				t.Errorf("canonical\n got %s\nwant %s", got.Canonical, tc.want)
			}
			if pinnedString(got.Pinned) != tc.pinned {
				t.Errorf("pinned = %s, want %s", pinnedString(got.Pinned), tc.pinned)
			}
		})
	}
}

// TestPyPIArbitraryEquality rejects wildcard and compound arbitrary equality pins (§8.2).
func TestPyPIArbitraryEquality(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		spec, coord, pinned string
	}{
		{"acme===1.*", "pypi:acme@===1.*", "false"},
		{"acme===1.0,!=1.1", "pypi:acme@===1.0,!=1.1", "false"},
		{"acme===1.0.0+local", "pypi:acme@1.0.0+local", "true"},
		{"acme-token===1.0.0", "pypi:acme-token@1.0.0", "true"},
	} {
		t.Run(tc.spec, func(t *testing.T) {
			got, err := LaunchID(Entry{Command: "uvx", Args: []string{"--from", tc.spec, "acme"}}, Context{})
			if err != nil {
				t.Fatal(err)
			}
			if got.Package != tc.coord || pinnedString(got.Pinned) != tc.pinned {
				t.Errorf("coordinate and pinned: got %q %s, want %q %s", got.Package, pinnedString(got.Pinned), tc.coord, tc.pinned)
			}
		})
	}
}

// TestPinnedFailClosed pins pinned false for every spec that is not an exact version, commit or
// digest: a mutation that turns one of them into pinned true fails here.
func TestPinnedFailClosed(t *testing.T) {
	t.Parallel()
	const hex40 = "0123456789abcdef0123456789abcdef01234567"
	for _, tc := range []struct {
		name, cmd string
		args      []string
		coord     string
		pinned    string
	}{
		{"pypi at range", "uvx", []string{"acme@>=1"}, "pypi:acme@>=1", "false"},
		{"pypi at wildcard", "uvx", []string{"acme@1.*"}, "pypi:acme@1.*", "false"},
		{"pypi at version", "uvx", []string{"acme@1.0"}, "pypi:acme@1.0", "true"},
		{"pypi eq empty", "uvx", []string{"acme=="}, "pypi:acme@==", "false"},
		{"pypi eq latest", "uvx", []string{"acme==latest"}, "pypi:acme@==latest", "false"},
		{"pypi eq version", "uvx", []string{"acme==1.0"}, "pypi:acme@1.0", "true"},
		{"pypi triple eq empty", "uvx", []string{"acme==="}, "pypi:acme@===", "false"},
		{"pypi git branch", "uvx", []string{"--from", "git+https://example.com/acme/x@main", "x"}, "pypi-git:git+https://example.com/acme/x@main", "false"},
		{"pypi git short ref", "uvx", []string{"--from", "git+https://example.com/acme/x@0123abc", "x"}, "pypi-git:git+https://example.com/acme/x@0123abc", "false"},
		{"pypi git no ref", "uvx", []string{"--from", "git+https://example.com/acme/x", "x"}, "pypi-git:git+https://example.com/acme/x", "false"},
		{"pypi git commit", "uvx", []string{"--from", "git+https://example.com/acme/x@" + hex40, "x"}, "pypi-git:git+https://example.com/acme/x@" + hex40, "true"},
		{"oci short digest", "docker", []string{"run", "acme/img@sha256:abc"}, "oci:docker.io/acme/img@sha256:abc", "false"},
		{"oci sha512 digest", "docker", []string{"run", "acme/img@sha512:" + strings.Repeat("a", 128)}, "oci:docker.io/acme/img@sha512:" + strings.Repeat("a", 128), "false"},
		{"oci full digest", "docker", []string{"run", "acme/img@sha256:" + strings.Repeat("a", 64)}, "oci:docker.io/acme/img@sha256:" + strings.Repeat("a", 64), "true"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := LaunchID(Entry{Command: tc.cmd, Args: tc.args}, Context{})
			if err != nil {
				t.Fatal(err)
			}
			if got.Package != tc.coord || pinnedString(got.Pinned) != tc.pinned {
				t.Errorf("got %q %s, want %q %s", got.Package, pinnedString(got.Pinned), tc.coord, tc.pinned)
			}
		})
	}
}

// TestLauncherOptionURLCredentials pins that a URL password in a launcher value option, written
// --opt URL or --opt=URL, is redacted in launcher_args (R1 of §8.2 step 6).
func TestLauncherOptionURLCredentials(t *testing.T) {
	t.Parallel()
	const url = "https://alice:{{secret:password:1}}@r.example.com/simple"
	const want = "=https://alice:<redacted>@r.example.com/simple"
	for _, tc := range []struct {
		name, cmd string
		args      []string
		opt       string
	}{
		{"uvx index-url", "uvx", []string{"--index-url", url, "acme"}, "--index-url"},
		{"uvx extra-index-url merged", "uvx", []string{"--extra-index-url=" + url, "acme"}, "--extra-index-url"},
		{"pipx index-url", "pipx", []string{"run", "--index-url", url, "acme"}, "--index-url"},
		{"pnpm registry", "pnpm", []string{"dlx", "--registry", url, "acme"}, "--registry"},
		{"npx registry merged", "npx", []string{"--registry=" + url, "acme"}, "--registry"},
		{"dnx source", "dnx", []string{"--source", url, "Acme.Tool"}, "--source"},
		{"dnx add-source after package", "dnx", []string{"Acme.Tool", "--add-source", url}, "--add-source"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := LaunchID(Entry{Command: tc.cmd, Args: tc.args}, Context{})
			if err != nil {
				t.Fatal(err)
			}
			s := string(got.Canonical)
			if strings.Contains(s, "secret:password") || !strings.Contains(s, `"`+tc.opt+want+`"`) {
				t.Errorf("launcher option not redacted: %s", s)
			}
		})
	}
}

// TestPackageURLCredentials covers primary/extra packages and explicit bins, including
// password rotation, percent-encoded passwords and preserved variable references (§8.2 step 6).
func TestPackageURLCredentials(t *testing.T) {
	t.Parallel()
	const revision = "0123456789abcdef0123456789abcdef01234567"
	for _, tc := range []struct {
		name, cmd string
		prefix    []string
		spec      string
		coord     string
		pinned    string
	}{
		{"npx git", "npx", nil, "git+https://Alice:PASSWORD@example.com/acme/x#" + revision, "npm-git:", "true"},
		{"npm url", "npm", []string{"exec"}, "https://Alice:PASSWORD@example.com/acme.tgz", "npm-url:", "false"},
		{"pnpm git", "pnpm", []string{"dlx"}, "git+ssh://Alice:PASSWORD@example.com/acme/x#" + revision, "npm-git:", "true"},
		{"yarn url", "yarn", []string{"dlx"}, "https://Alice:PASSWORD@example.com/acme.tgz", "npm-url:", "false"},
		{"bunx url", "bunx", nil, "http://Alice:PASSWORD@example.com/acme.tgz", "npm-url:", "false"},
		{"uvx git", "uvx", []string{"--from"}, "git+https://Alice:PASSWORD@example.com/acme/x@" + revision, "pypi-git:", "true"},
		{"pipx git", "pipx", []string{"run", "--spec"}, "git+https://Alice:PASSWORD@example.com/acme/x@" + revision, "pypi-git:", "true"},
		{"extra package", "npx", []string{"-p", "acme@1.0.0", "-p"}, "git+https://Alice:PASSWORD@example.com/acme/x#" + revision, "npm:acme@1.0.0", "true"},
		{"explicit bin", "npx", []string{"-p", "acme@1.0.0"}, "https://Alice:PASSWORD@example.com/acme", "npm:acme@1.0.0", "true"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var baseline Launch
			for i, password := range []string{"{{secret:password:1}}", "{{secret:password:2}}", "%7B%7Bsecret%3Apassword%3A3%7D%7D", "${PASSWORD}"} {
				spec := strings.ReplaceAll(tc.spec, "PASSWORD", password)
				got, err := LaunchID(Entry{Command: tc.cmd, Args: append(slices.Clone(tc.prefix), spec)}, Context{})
				if err != nil {
					t.Fatal(err)
				}
				marker := "<redacted>"
				if password == "${PASSWORD}" {
					marker = password
				}
				wantURL := strings.ReplaceAll(tc.spec, "PASSWORD", marker)
				wantPackage := tc.coord
				if strings.HasSuffix(wantPackage, ":") {
					wantPackage += wantURL
				}
				if got.Package != wantPackage {
					t.Errorf("package: got %q, want %q", got.Package, wantPackage)
				}
				if !bytes.Contains(got.Canonical, []byte(wantURL)) || pinnedString(got.Pinned) != tc.pinned {
					t.Error("canonical URL or pinned differs from expectation")
				}
				if i == 0 {
					baseline = got
				} else if marker == "<redacted>" && (got.ID != baseline.ID || !bytes.Equal(got.Canonical, baseline.Canonical)) {
					t.Error("password rotation changes identity or canonical bytes")
				}
			}
		})
	}
}

// TestLauncherWithoutPackage: a launcher whose package is empty or absent is not pinned. Null
// would read as "not a package launcher". The canonical object has no pinned member, so the
// identity is that of the reference; a local path and a direct binary stay null.
func TestLauncherWithoutPackage(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, cmd string
		args      []string
		want      string
		pinned    string
	}{
		{"npx empty package", "npx", []string{"--package=", "acme-bin"}, `{"args":[],"bin":"acme-bin","cmd":"npx","env_keys":[],"t":"stdio"}`, "false"},
		{"npx empty first package", "npx", []string{"-p", "", "-p", "acme@1.0.0", "acme-bin"}, `{"args":[],"bin":"acme-bin","cmd":"npx","env_keys":[],"launcher_args":["--package=npm:acme@1.0.0"],"t":"stdio"}`, "false"},
		{"npx call", "npx", []string{"-c", "acme-bin"}, `{"args":[],"cmd":"npx","env_keys":[],"launcher_args":["-c=acme-bin"],"t":"stdio"}`, "false"},
		{"npx alone", "npx", nil, `{"args":[],"cmd":"npx","env_keys":[],"t":"stdio"}`, "false"},
		{"pnpm empty package", "pnpm", []string{"dlx", "--package=", "acme-bin"}, `{"args":[],"bin":"acme-bin","cmd":"pnpm-dlx","env_keys":[],"t":"stdio"}`, "false"},
		{"yarn empty package", "yarn", []string{"dlx", "-p", "", "acme-bin"}, `{"args":[],"bin":"acme-bin","cmd":"yarn-dlx","env_keys":[],"t":"stdio"}`, "false"},
		{"bunx empty package", "bunx", []string{"--package=", "acme-bin"}, `{"args":[],"bin":"acme-bin","cmd":"bunx","env_keys":[],"t":"stdio"}`, "false"},
		{"uvx empty from", "uvx", []string{"--from=", "acme-bin"}, `{"args":[],"bin":"acme-bin","cmd":"uvx","env_keys":[],"t":"stdio"}`, "false"},
		{"uvx from without value", "uvx", []string{"--from"}, `{"args":[],"cmd":"uvx","env_keys":[],"t":"stdio"}`, "false"},
		{"pipx empty spec", "pipx", []string{"run", "--spec=", "acme-bin"}, `{"args":[],"bin":"acme-bin","cmd":"pipx-run","env_keys":[],"t":"stdio"}`, "false"},
		{"dnx alone", "dnx", nil, `{"args":[],"cmd":"dnx","env_keys":[],"t":"stdio"}`, "false"},
		{"docker without image", "docker", []string{"run", "--rm"}, `{"args":[],"cmd":"docker-run","env_keys":[],"t":"stdio"}`, "false"},
		{"podman without image", "podman", []string{"run"}, `{"args":[],"cmd":"podman-run","env_keys":[],"t":"stdio"}`, "false"},
		{"npx local path", "npx", []string{"./acme"}, `{"args":[],"cmd":"npx","env_keys":[],"pkg":"npm-file:./acme","t":"stdio"}`, "null"},
		{"direct binary", "acme-mcp", nil, `{"args":[],"cmd":"acme-mcp","env_keys":[],"t":"stdio"}`, "null"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := LaunchID(Entry{Command: tc.cmd, Args: tc.args}, Context{})
			if err != nil {
				t.Fatal(err)
			}
			if string(got.Canonical) != tc.want {
				t.Errorf("canonical\n got %s\nwant %s", got.Canonical, tc.want)
			}
			if pinnedString(got.Pinned) != tc.pinned {
				t.Errorf("pinned = %s, want %s", pinnedString(got.Pinned), tc.pinned)
			}
		})
	}
}

// TestPackageOutputCredentials: Launch.Package reaches inventories and reports, so it carries no
// URL credential in any spelling of a spec. The hashed pkg member keeps the form of the
// reference, so that no released identity moves.
func TestPackageOutputCredentials(t *testing.T) {
	t.Parallel()
	const revision = "0123456789abcdef0123456789abcdef01234567"
	const password = "{{secret:password:1}}"
	token := "ghp_" + strings.Repeat("a", 36)
	for _, tc := range []struct {
		name, cmd string
		args      []string
		want      string
	}{
		{"pypi direct reference", "uvx", []string{"--from", "acme @ git+https://alice:" + password + "@example.com/x@" + revision, "acme"}, "pypi:acme@git+https://alice:<redacted>@example.com/x@" + revision},
		{"npm name at url", "npx", []string{"acme@https://alice:" + password + "@example.com/x.tgz"}, "npm:acme@https://alice:<redacted>@example.com/x.tgz"},
		{"npm name at git", "pnpm", []string{"dlx", "acme@git+ssh://alice:" + password + "@example.com/x"}, "npm:acme@git+ssh://alice:<redacted>@example.com/x"},
		{"token as user", "uvx", []string{"--from", "git+https://opaque@example.com/x@" + revision, "x"}, "pypi-git:git+https://<redacted>@example.com/x@" + revision},
		{"token as user, empty password", "npx", []string{"git+https://opaque:@example.com/x#" + revision}, "npm-git:git+https://<redacted>:@example.com/x#" + revision},
		{"token as user, fixed password", "npx", []string{"https://" + token + ":x-oauth-basic@example.com/x.tgz"}, "npm-url:https://<redacted>:<redacted>@example.com/x.tgz"},
		{"unescaped at sign", "npx", []string{"https://alice:one@two@example.com/x.tgz"}, "npm-url:https://alice:<redacted>@example.com/x.tgz"},
		{"credential query", "npx", []string{"https://example.com/x.tgz?token=opaque&v=1"}, "npm-url:https://example.com/x.tgz?token=<redacted>&v=1"},
		{"reference as user", "npx", []string{"git+https://${env:ACME_TOKEN}@example.com/x"}, "npm-git:git+https://${ACME_TOKEN}@example.com/x"},
		{"reference as password", "npx", []string{"git+https://alice:${ACME_TOKEN}@example.com/x"}, "npm-git:git+https://alice:${ACME_TOKEN}@example.com/x"},
		{"ssh user is not a credential", "npx", []string{"git+ssh://git@example.com/x#" + revision}, "npm-git:git+ssh://git@example.com/x#" + revision},
		{"no user information", "uvx", []string{"--from", "git+https://example.com/x@" + revision, "x"}, "pypi-git:git+https://example.com/x@" + revision},
		{"scoped name", "npx", []string{"@acme/x@1.0.0"}, "npm:@acme/x@1.0.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := LaunchID(Entry{Command: tc.cmd, Args: tc.args}, Context{})
			if err != nil {
				t.Fatal(err)
			}
			if got.Package != tc.want {
				t.Errorf("package = %q, want %q", got.Package, tc.want)
			}
		})
	}
	// The identity of a spec outside the R1 form is the released one.
	got, err := LaunchID(Entry{Command: "npx", Args: []string{"git+https://opaque@example.com/x"}}, Context{})
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"args":[],"cmd":"npx","env_keys":[],"pkg":"npm-git:git+https://opaque@example.com/x","t":"stdio"}`
	if string(got.Canonical) != want {
		t.Errorf("canonical\n got %s\nwant %s", got.Canonical, want)
	}
}

// TestContainerDoubleDash pins the reference's known deviation: "--" consumes the image
// as an option value, so the next positional becomes the coordinate. Project decision: this package keeps that behaviour.
func TestContainerDoubleDash(t *testing.T) {
	t.Parallel()
	for _, cmd := range []string{"docker", "podman"} {
		t.Run(cmd, func(t *testing.T) {
			got, err := LaunchID(Entry{Command: cmd, Args: []string{"run", "--", "acme/image:1", "acme-bin", "serve"}}, Context{})
			if err != nil {
				t.Fatal(err)
			}
			want := `{"args":["serve"],"cmd":"` + cmd + `-run","env_keys":[],"launcher_args":["--=acme/image:1"],"pkg":"oci:docker.io/library/acme-bin:latest","t":"stdio"}`
			if string(got.Canonical) != want {
				t.Errorf("canonical:\n got %s\nwant %s", got.Canonical, want)
			}
			if pinnedString(got.Pinned) != "false" {
				t.Error("container without digest reported pinned")
			}
		})
	}
}

// TestUvxFromEq: the uvx spellings of §8.2 have one identity.
func TestUvxFromEq(t *testing.T) {
	t.Parallel()
	const want = "sl1:rc9nfx38pv8vyt8b0fqaaq37xx"
	for _, e := range []Entry{
		{Command: "uvx", Args: []string{"--from", "mcp-server-fetch==2025.4.7", "mcp-server-fetch"}},
		{Command: "uvx", Args: []string{"mcp-server-fetch@2025.4.7"}},
		{Command: "uv", Args: []string{"tool", "run", "mcp-server-fetch@2025.4.7"}},
	} {
		got, err := LaunchID(e, Context{})
		if err != nil {
			t.Fatalf("%q: %v", e.Args, err)
		}
		if got.ID != want || pinnedString(got.Pinned) != "true" || got.Package != "pypi:mcp-server-fetch@2025.4.7" {
			t.Errorf("%q: id %s pinned %s package %q", e.Args, got.ID, pinnedString(got.Pinned), got.Package)
		}
	}
}

// TestDockerDigestLauncherArgs: the env option is kept with its value
// redacted, -i and --rm are dropped.
func TestDockerDigestLauncherArgs(t *testing.T) {
	t.Parallel()
	e, c := vectorByID(t, "docker-digest").entry()
	got, err := LaunchID(e, c)
	if err != nil {
		t.Fatalf("LaunchID: %v", err)
	}
	s := string(got.Canonical)
	if !strings.Contains(s, `"launcher_args":["--env=GITHUB_PERSONAL_ACCESS_TOKEN=<redacted>"]`) {
		t.Errorf("launcher_args not as expected: %s", s)
	}
	for _, dropped := range []string{`"-i"`, `"--rm"`, `"--interactive"`} {
		if strings.Contains(s, dropped) {
			t.Errorf("canonical keeps %s: %s", dropped, s)
		}
	}
	if !slices.Contains(e.Args, "-i") || !slices.Contains(e.Args, "--rm") {
		t.Fatalf("vector input changed: %q", e.Args)
	}
}

// TestAutoYes: AutoYes is true only when -y or --yes is one of the launcher's own options:
// before the package for npx, npm exec and npm x; before "--" for dnx, whose options may follow
// the package. The flag of the server, after the package or after "--", is not one, and it
// changes neither the identity nor pinned.
func TestAutoYes(t *testing.T) {
	t.Parallel()
	ctx := Context{Home: "/home/alice"}
	for _, tc := range []struct {
		name, cmd string
		args      []string
		want      bool
	}{
		{"npx -y", "npx", []string{"-y", "pkg"}, true},
		{"npx --yes", "npx", []string{"--yes", "pkg@latest"}, true},
		{"npx path", "/usr/bin/npx", []string{"--quiet", "-y", "pkg"}, true},
		{"npm exec", "npm", []string{"exec", "--yes", "--", "pkg"}, true},
		{"cmd shim", "cmd", []string{"/c", "npx", "-y", "pkg"}, true},
		{"dnx", "dnx", []string{"-y", "Acme.Tool"}, true},
		{"dnx after package", "dnx", []string{"Acme.Tool", "--yes"}, true},
		{"server -y", "npx", []string{"pkg", "-y"}, false},
		{"server after --", "npx", []string{"--", "pkg", "--yes"}, false},
		{"package option value", "npx", []string{"-p", "pkg", "bin", "--yes"}, false},
		{"dnx server after --", "dnx", []string{"Acme.Tool", "--", "-y"}, false},
		{"uvx", "uvx", []string{"pkg", "-y"}, false},
		{"docker", "docker", []string{"run", "-y", "image"}, false},
		{"direct", "acme-mcp", []string{"-y"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			l, err := LaunchID(Entry{Command: tc.cmd, Args: tc.args}, ctx)
			if err != nil {
				t.Fatal(err)
			}
			if l.AutoYes != tc.want {
				t.Errorf("AutoYes = %v, want %v", l.AutoYes, tc.want)
			}
		})
	}
	with, err := LaunchID(Entry{Command: "npx", Args: []string{"-y", "pkg"}}, ctx)
	if err != nil {
		t.Fatal(err)
	}
	without, err := LaunchID(Entry{Command: "npx", Args: []string{"pkg"}}, ctx)
	if err != nil {
		t.Fatal(err)
	}
	if with.ID != without.ID || *with.Pinned != *without.Pinned {
		t.Errorf("-y changed the identity: %s %s", with.ID, without.ID)
	}
}

// coordinateFunc is the signature of the coordinate functions, so that the negative control can
// hand the check a deliberately broken one.
type coordinateFunc func(string) (string, *bool)

// coordinateProblems checks spec with every coordinate function; "" when all results hold.
func coordinateProblems(spec string) string {
	for _, f := range []struct {
		kinds      []string
		coordinate coordinateFunc
	}{
		{[]string{"npm-file:", "npm-url:", "npm-git:", "npm:"}, npmCoordinate},
		{[]string{"pypi-git:", "pypi:"}, pypiCoordinate},
		{[]string{"nuget:"}, nugetCoordinate},
		{[]string{"oci:"}, ociCoordinate},
	} {
		if msg := coordinateProblem(f.coordinate, f.kinds, spec); msg != "" {
			return msg
		}
	}
	return ""
}

// coordinateProblem returns "" when the coordinate of spec has one of the kinds, pinned is null
// exactly for a local path, and pinned is true only for a full commit, a sha256 digest or a
// version without a range. It does not use the expressions of coordinates.go.
func coordinateProblem(coordinate coordinateFunc, kinds []string, spec string) string {
	coord, pinned := coordinate(spec)
	i := slices.IndexFunc(kinds, func(k string) bool { return strings.HasPrefix(coord, k) })
	if i < 0 {
		return "coordinate " + coord + " has an unknown kind"
	}
	if (pinned == nil) != (kinds[i] == "npm-file:") {
		return "coordinate " + coord + ": pinned is null for a package or set for a local path"
	}
	if pinned == nil || !*pinned {
		return ""
	}
	sep := "@"
	if kinds[i] == "npm-git:" {
		sep = "#"
	}
	at := strings.LastIndex(coord, sep)
	if at < 0 {
		return "coordinate " + coord + " is pinned without a version"
	}
	version := strings.TrimSuffix(coord[at+1:], "\n") // Python's $ allows one final newline
	exact := false
	switch kinds[i] {
	case "npm-git:", "pypi-git:":
		exact = isHex(version, 40) || isHex(version, 64)
	case "oci:":
		digest, ok := strings.CutPrefix(version, "sha256:")
		exact = ok && isHex(digest, 64)
	case "npm:", "pypi:", "nuget:":
		exact = strings.IndexFunc(version, unicode.IsDigit) == 0 && !strings.ContainsAny(version, "^~<>=*|, \n")
	}
	if !exact {
		return "coordinate " + coord + " is pinned without an exact version, commit or digest"
	}
	return ""
}

func isHex(s string, length int) bool {
	return len(s) == length && strings.Trim(strings.ToLower(s), "0123456789abcdef") == ""
}

// TestCoordinateProblem runs the check of FuzzLaunchID over specs near the pinned border, and is
// its negative control: a function that pins everything, or nothing with a value, is caught.
func TestCoordinateProblem(t *testing.T) {
	t.Parallel()
	for _, spec := range []string{
		"", "@", "@acme", "@acme/x@", "acme@1.2.3", "acme@^1.2.3", "acme@1.2", "acme@=v1.2.3", "acme@1.2.3\n",
		"acme@1.2.3 || 2", "acme@1.2.3 - 2.0.0", "acme==1.0,<2", "acme==1.0 || 2",
		"./acme", "file:acme", "https://example.com/a.tgz", "acme/x#main", "acme/x#" + strings.Repeat("a", 40),
		"git+https://example.com/acme/x@" + strings.Repeat("B", 64), "acme[a@1,b]==1.0", "acme==1.*", "acme===", "acme@1.*",
		"acme/x@sha256:" + strings.Repeat("c", 64), "acme/x@sha256:" + strings.Repeat("c", 63), "localhost:5000/x:1",
	} {
		if msg := coordinateProblems(spec); msg != "" {
			t.Errorf("%q: %s", spec, msg)
		}
	}
	for _, tc := range []struct {
		name, coord string
		pinned      *bool
	}{
		{"range", "npm:acme@^1.0.0", boolPtr(true)},
		{"no version", "npm:acme", boolPtr(true)},
		{"wildcard", "pypi:acme@1.*", boolPtr(true)},
		{"branch", "npm-git:acme/x#main", boolPtr(true)},
		{"short commit", "pypi-git:git+https://example.com/acme/x@0123abc", boolPtr(true)},
		{"tag", "oci:docker.io/acme/x:1", boolPtr(true)},
		{"short digest", "oci:docker.io/acme/x@sha256:abc", boolPtr(true)},
		{"url", "npm-url:https://example.com/a.tgz", boolPtr(true)},
		{"unknown kind", "gem:acme@1.0.0", boolPtr(false)},
		{"null for a package", "npm:acme@1.0.0", nil},
		{"value for a path", "npm-file:./acme", boolPtr(false)},
	} {
		broken := func(string) (string, *bool) { return tc.coord, tc.pinned }
		kinds := []string{"npm-file:", "npm-url:", "npm-git:", "npm:", "pypi-git:", "pypi:", "oci:"}
		if coordinateProblem(broken, kinds, "") == "" {
			t.Errorf("%s: the check accepts %s", tc.name, tc.coord)
		}
	}
}
