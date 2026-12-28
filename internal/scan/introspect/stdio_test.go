// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package introspect

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/secruna/secruna/pkg/mcpid"
)

// pinnedNode and pinnedUV are image references of the test image list. The digests are made
// up: no test of this file reaches a registry.
const (
	pinnedNode = "docker.io/library/node@sha256:" + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	pinnedUV   = "ghcr.io/acme/uv@sha256:" + "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
)

// answer is what the fake server says to one request: a result, a JSON-RPC error, or nothing.
type answer struct {
	result any
	code   int // JSON-RPC error code when result is nil
	silent bool
}

// fakeHost is the process-start probe of these tests. It is the only way the package can
// start a program, and it records every program it was asked for. Its "container" is an
// in-memory MCP server that speaks newline-delimited JSON-RPC.
type fakeHost struct {
	onPath map[string]string          // program name → absolute path
	serve  func(method string) answer // nil: the legacy server of legacyServer
	fail   error                      // what Start returns instead of a container
	// killErr is what the kill returns; with hangKill the kill returns only when its context ends.
	killErr  error
	hangKill bool
	exits    bool // the runtime's client ends at once, without an answer
	mu       sync.Mutex
	looked   []string
	calls    [][]string // path and arguments of every Start and Run, in order
	procs    []*fakeProc
}

func (h *fakeHost) LookPath(name string) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.looked = append(h.looked, name)
	if p, ok := h.onPath[name]; ok {
		return p, nil
	}

	return "", errors.New("not found")
}

func (h *fakeHost) Start(_ context.Context, path string, args []string) (io.ReadWriteCloser, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.calls = append(h.calls, append([]string{path}, args...))
	if h.fail != nil {
		return nil, h.fail
	}
	p := newFakeProc(h)
	h.procs = append(h.procs, p)
	if h.exits {
		_ = p.inR.Close()
		_ = p.outW.Close()
	}

	return p, nil
}

// Run records the call; "kill" ends every started container, as the runtime would, unless
// the test makes it fail or hang.
func (h *fakeHost) Run(ctx context.Context, path string, args []string) error {
	h.mu.Lock()
	h.calls = append(h.calls, append([]string{path}, args...))
	procs := h.procs
	h.mu.Unlock()
	if h.hangKill {
		<-ctx.Done()

		return ctx.Err()
	}
	if h.killErr != nil {
		return h.killErr
	}
	for _, p := range procs {
		_ = p.Close()
	}

	return nil
}

func (h *fakeHost) recorded() [][]string {
	h.mu.Lock()
	defer h.mu.Unlock()

	return append([][]string{}, h.calls...)
}

type fakeProc struct {
	inR  *io.PipeReader
	inW  *io.PipeWriter
	outR *io.PipeReader
	outW *io.PipeWriter
}

func newFakeProc(h *fakeHost) *fakeProc {
	p := &fakeProc{}
	p.inR, p.inW = io.Pipe()
	p.outR, p.outW = io.Pipe()
	go func() {
		lines := bufio.NewScanner(p.inR)
		lines.Buffer(nil, 1<<20)
		for lines.Scan() {
			var req struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
			}
			if json.Unmarshal(lines.Bytes(), &req) != nil || req.ID == nil {
				continue // a notification
			}
			serve := h.serve
			if serve == nil {
				serve = legacyServer(tool("alpha", "first"), tool("beta", "second"))
			}
			a := serve(req.Method)
			if a.silent {
				continue
			}
			msg := map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": a.result}
			if a.result == nil {
				delete(msg, "result")
				msg["error"] = map[string]any{"code": a.code, "message": "refused"}
			}
			line, _ := json.Marshal(msg)
			if _, err := p.outW.Write(append(line, '\n')); err != nil {
				return
			}
		}
		_ = p.outW.Close()
	}()

	return p
}

func (p *fakeProc) Read(b []byte) (int, error)  { return p.outR.Read(b) }
func (p *fakeProc) Write(b []byte) (int, error) { return p.inW.Write(b) }
func (p *fakeProc) Close() error {
	_ = p.inW.Close()
	_ = p.outW.Close()

	return p.outR.Close()
}

// legacyServer answers initialize and tools/list and refuses every other method, as a server
// of the 2025-06-18 revision does.
func legacyServer(tools ...string) func(string) answer {
	return func(method string) answer {
		switch method {
		case "initialize":
			return answer{result: map[string]any{
				"protocolVersion": legacyVersion, "instructions": "Use with care.",
				"serverInfo": map[string]any{"name": "acme-files", "version": "1.0.0"},
			}}
		case "tools/list":
			raw := make([]json.RawMessage, len(tools))
			for i, t := range tools {
				raw[i] = json.RawMessage(t)
			}

			return answer{result: map[string]any{"tools": raw}}
		}

		return answer{code: -32601}
	}
}

// modernServer answers server/discover and tools/list.
func modernServer(tools ...string) func(string) answer {
	legacy := legacyServer(tools...)

	return func(method string) answer {
		if method == "server/discover" {
			return answer{result: map[string]any{
				"supportedVersions": []string{modernVersion},
				"_meta":             map[string]any{mcp.MetaKeyServerInfo: map[string]any{"name": "acme-files", "version": "2.0.0"}},
			}}
		}
		if method == "initialize" {
			return answer{code: -32601}
		}

		return legacy(method)
	}
}

// fakeClock hands out timers that fire only when a test fires them.
type fakeClock struct {
	mu     sync.Mutex
	timers map[time.Duration]context.CancelFunc
	asked  chan time.Duration
}

func newFakeClock() *fakeClock {
	return &fakeClock{timers: map[time.Duration]context.CancelFunc{}, asked: make(chan time.Duration, 16)}
}

// Timeout stands in for context.WithTimeout: the context ends when the test fires d.
func (c *fakeClock) Timeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ctx, cancel := context.WithCancel(ctx)
	c.timers[d] = cancel
	c.asked <- d

	return ctx, cancel
}

func (c *fakeClock) fire(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.timers[d]()
}

// stdioTarget builds the target of a configured stdio entry with the real identity code.
func stdioTarget(t *testing.T, command string, args ...string) StdioTarget {
	t.Helper()
	l, err := mcpid.LaunchID(mcpid.Entry{Transport: "stdio", Command: command, Args: args, EnvKeys: []string{"API_TOKEN"}},
		mcpid.Context{Home: "/home/alice", Workspace: "/home/alice/repo"})
	if err != nil {
		t.Fatalf("LaunchID: %v", err)
	}

	return StdioTarget{Name: "local", LaunchID: l.ID, Canonical: l.Canonical}
}

// stdioOptions are the options of a run with both flags, docker on PATH, the test image list,
// a clock that never fires and a fixed container name.
func stdioOptions(h *fakeHost, servers ...StdioTarget) StdioOptions {
	if h.onPath == nil {
		h.onPath = map[string]string{"docker": "/usr/bin/docker"}
	}

	return StdioOptions{
		Enabled: true, AllowExec: true, Servers: servers, Host: h, Timeout: newFakeClock().Timeout,
		Roots:  []string{"/srv/acme/scanned"},
		Images: []string{"npx " + pinnedNode, "uvx " + pinnedUV, "pipx-run docker.io/acme/unpinned:1"},
		NewID:  func() string { return "t1" },
	}
}

// wantRun is the documented command line, written out here and not derived from the code.
func wantRun(network, image string, command ...string) []string {
	return append([]string{
		"/usr/bin/docker", "run", "--rm", "-i", "--network", network, "--read-only", "--tmpfs", "/tmp:rw,size=256m",
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "256", "--memory", "512m", "--cpus", "1",
		"--user", "65532:65532", "--env", "HOME=/tmp",
		// the docker client copies the proxies of its own configuration unless the names are set
		"--env", "HTTP_PROXY=", "--env", "http_proxy=", "--env", "HTTPS_PROXY=", "--env", "https_proxy=",
		"--env", "FTP_PROXY=", "--env", "ftp_proxy=", "--env", "NO_PROXY=", "--env", "no_proxy=",
		"--env", "ALL_PROXY=", "--env", "all_proxy=",
		"--name", "secruna-introspect-t1", image,
	}, command...)
}

var wantKill = []string{"/usr/bin/docker", "kill", "secruna-introspect-t1"} //nolint:gochecknoglobals // test constant

// TestStdioArguments: the runtime is called with exactly the documented hardening, the image
// of the launcher and the launcher's command. Options that the configuration gives to docker
// (volume, env, env-file, mount, privileged, network) are never applied, and neither the
// configured environment names nor the host environment appear.
func TestStdioArguments(t *testing.T) {
	t.Setenv("API_TOKEN", "host-value-that-must-not-travel")

	cases := []struct {
		name    string
		target  StdioTarget
		network string
		want    []string
	}{
		{
			"docker run with a home volume", stdioTarget(t, "docker", "run", "-i", "--rm", "-v", "~/:/data", "acme/files:1.0", "/data"), "",
			wantRun("none", "docker.io/acme/files:1.0", "/data"),
		},
		{
			"docker run with every refused option",
			stdioTarget(t, "docker", "run", "--volume", "/:/host", "--env", "API_TOKEN", "-e", "MODE=fast", "--env-file", "./server.env",
				"--mount", "type=bind,source=/,target=/host", "--privileged", "--network", "host", "acme/files:1.0"), "",
			wantRun("none", "docker.io/acme/files:1.0"),
		},
		{
			"podman run uses the runtime that was found", stdioTarget(t, "podman", "run", "--rm", "registry.example.com/acme/files:2"), "none",
			wantRun("none", "registry.example.com/acme/files:2"),
		},
		{
			"npx with the bridge network", stdioTarget(t, "npx", "-y", "@acme/server@1.2.3", "--verbose"), "bridge",
			wantRun("bridge", pinnedNode, "npx", "--yes", "@acme/server@1.2.3", "--verbose"),
		},
		{
			"uvx with the bridge network", stdioTarget(t, "uvx", "acme-server==2.0.0"), "bridge",
			wantRun("bridge", pinnedUV, "uvx", "acme-server==2.0.0"),
		},
		{
			"package coordinate with an empty version",
			StdioTarget{Name: "local", Canonical: []byte(`{"t":"stdio","cmd":"uvx","pkg":"pypi:acme-server@","args":[],"env_keys":[]}`)},
			"bridge",
			wantRun("bridge", pinnedUV, "uvx", "acme-server"),
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := &fakeHost{}
			o := stdioOptions(h, c.target)
			o.Network = c.network
			res, err := RunStdio(t.Context(), o)
			if err != nil {
				t.Fatalf("RunStdio: %v", err)
			}
			if diff := cmp.Diff([][]string{c.want, wantKill}, h.recorded()); diff != "" {
				t.Errorf("programs started (-want +got):\n%s", diff)
			}
			if len(res.Servers) != 1 || res.Servers[0].Status != StatusIntrospected {
				t.Fatalf("servers = %+v, diagnostics = %+v", res.Servers, res.Diagnostics)
			}
			image := c.want[len(wantRun("", ""))-1]
			if diff := cmp.Diff([]string{"/usr/bin/docker run " + image, "/usr/bin/docker kill"}, res.Executed); diff != "" {
				t.Errorf("executed (-want +got):\n%s", diff)
			}
		})
	}
}

// TestStdioUnavailable: a server that would need the host is reported
// introspection_unavailable and no program is started for it.
func TestStdioUnavailable(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		target  StdioTarget
		network string
		detail  string
	}{
		{"script run by a host interpreter", stdioTarget(t, "node", "./server.js"), "bridge", DetailHostProgram},
		{"binary of the host", stdioTarget(t, "/usr/local/bin/x"), "bridge", DetailHostProgram},
		{"binary of the repository", stdioTarget(t, "./bin/server", "--stdio"), "bridge", DetailHostProgram},
		{"package in the repository", stdioTarget(t, "npx", "-y", "./tools/server"), "bridge", DetailLocal},
		{"Python package in the repository", stdioTarget(t, "uvx", "./server"), "bridge", DetailLocal},
		{"Python package in the home directory", stdioTarget(t, "uvx", "--from", "~/server", "serve"), "bridge", DetailLocal},
		{"redacted argument", stdioTarget(t, "npx", "-y", "@acme/server", "--api-key", "example"), "bridge", DetailRedacted},
		{"redacted container argument", stdioTarget(t, "docker", "run", "acme/files:1.0", "--token=example"), "", DetailRedacted},
		{"absolute host path", stdioTarget(t, "npx", "-y", "@acme/server", "/home/alice/notes"), "bridge", DetailHostPath},
		{"home path", stdioTarget(t, "uvx", "acme-server", "--dir=~/notes"), "bridge", DetailHostPath},
		{"relative host path", stdioTarget(t, "npx", "-y", "@acme/server", "./data"), "bridge", DetailHostPath},
		{"host path after a colon", stdioTarget(t, "npx", "-y", "@acme/server", "--dir:/srv/data"), "bridge", DetailHostPath},
		{"host path in a list", stdioTarget(t, "npx", "-y", "@acme/server", "--dirs=data,/srv/data"), "bridge", DetailHostPath},
		{"host path joined to a short option", stdioTarget(t, "npx", "-y", "@acme/server", "-d/srv/data"), "bridge", DetailHostPath},
		{"home path for a container", stdioTarget(t, "docker", "run", "acme/files:1.0", "~/notes"), "", DetailHostPath},
		{"launcher without a pinned image", stdioTarget(t, "pipx", "run", "acme-server"), "bridge", DetailNoImage},
		{"launcher that is not in the image list", stdioTarget(t, "bunx", "@acme/server"), "bridge", DetailNoImage},
		{"package runner without the network", stdioTarget(t, "npx", "-y", "@acme/server"), "", DetailNeedsNetwork},
		{"launcher option", stdioTarget(t, "npx", "--registry", "https://npm.example.com", "@acme/server"), "bridge", DetailUnsupported},
		{"package with another binary", stdioTarget(t, "npx", "-p", "@acme/server", "other"), "bridge", DetailUnsupported},
		{"package from a URL", stdioTarget(t, "npx", "-y", "https://example.com/server.tgz"), "bridge", DetailUnsupported},
		{"requirement with a direct URL", stdioTarget(t, "uvx", "acme-server @ https://example.com/server.whl"), "bridge", DetailUnsupported},
		{"requirement with a version that is not a number", stdioTarget(t, "uvx", "acme-server@beta"), "bridge", DetailUnsupported},
		{"image that is a variable", stdioTarget(t, "docker", "run", "${IMAGE}"), "", DetailUnsupported},
		{"unreadable launch definition", StdioTarget{Name: "local", Canonical: []byte("{")}, "bridge", DetailUnsupported},
		{"launch definition of a remote server", StdioTarget{Name: "local", Canonical: []byte(`{"t":"http","url":"https://mcp.example.com"}`)}, "", DetailUnsupported},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			h := &fakeHost{}
			o := stdioOptions(h, c.target)
			o.Network = c.network
			res, err := RunStdio(t.Context(), o)
			if err != nil {
				t.Fatalf("RunStdio: %v", err)
			}
			if len(h.recorded()) != 0 || len(res.Executed) != 0 {
				t.Errorf("programs started = %v, executed = %v; want none", h.recorded(), res.Executed)
			}
			want := []ServerRecord{{Name: "local", LaunchID: c.target.LaunchID, Status: StatusNotIntrospected, Reason: c.detail}}
			if diff := cmp.Diff(want, res.Servers, cmp.AllowUnexported(ServerRecord{})); diff != "" {
				t.Errorf("servers (-want +got):\n%s", diff)
			}
			wantDiag := []Diagnostic{{Code: CodeUnavailable, Class: "warning", Server: "local", Detail: c.detail}}
			if diff := cmp.Diff(wantDiag, res.Diagnostics); diff != "" {
				t.Errorf("diagnostics (-want +got):\n%s", diff)
			}
		})
	}
}

// TestStdioListing: the handshake and tools/list over stdin and stdout give the same record
// as a remote server, without auth_posture; the texts stay in memory.
func TestStdioListing(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		name    string
		serve   func(string) answer
		version string
		release string
		length  int
	}{
		{"initialize after a refused discover", legacyServer(tool("beta", "second"), tool("alpha", "first")), legacyVersion, "1.0.0", 14},
		{"server/discover", modernServer(tool("beta", "second"), tool("alpha", "first")), modernVersion, "2.0.0", 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			h := &fakeHost{serve: c.serve}
			res, err := RunStdio(t.Context(), stdioOptions(h, stdioTarget(t, "docker", "run", "acme/files:1.0")))
			if err != nil || len(res.Servers) != 1 {
				t.Fatalf("RunStdio: %v, servers = %+v", err, res.Servers)
			}
			got := res.Servers[0]
			if got.Status != StatusIntrospected || got.ProtocolVersion != c.version || got.ServerName != "acme-files" ||
				got.ServerVersion != c.release || got.InstructionsLength != c.length || got.AuthPosture != "" ||
				!strings.HasPrefix(got.SurfaceHash, "ss1:") {
				t.Errorf("server = %+v", got)
			}
			if len(got.Tools) != 2 || got.Tools[0].Name != "alpha" || got.Tools[1].Name != "beta" || !strings.HasPrefix(got.Tools[0].ToolHash, "st1:") {
				t.Errorf("tools = %+v", got.Tools)
			}
			if texts := got.Texts(); len(texts) != 2 || texts[0].Description == nil || *texts[0].Description != "first" {
				t.Errorf("texts = %+v", texts)
			}
			if raw, _ := json.Marshal(res); strings.Contains(string(raw), "first") || strings.Contains(string(raw), "Use with care") {
				t.Errorf("encoded result holds server text: %s", raw)
			}
			if len(res.Diagnostics) != 0 {
				t.Errorf("diagnostics = %+v", res.Diagnostics)
			}
		})
	}
}

// TestStdioFailures: a server that breaks the protocol or the size limit is "failed", the
// container is killed, and the diagnostic carries a constant and no server text.
func TestStdioFailures(t *testing.T) {
	t.Parallel()

	big := legacyServer(tool("big", strings.Repeat("x", 8192)))
	refuses := func(string) answer { return answer{code: -32000} }
	for _, c := range []struct {
		name   string
		serve  func(string) answer
		limits Limits
		detail string
	}{
		{"every request refused", refuses, Limits{}, DetailProtocol},
		{"output over the size limit", big, Limits{Bytes: 2048}, DetailByteLimit},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			h := &fakeHost{serve: c.serve}
			o := stdioOptions(h, stdioTarget(t, "docker", "run", "acme/files:1.0"))
			o.Limits = c.limits
			res, err := RunStdio(t.Context(), o)
			if err != nil || len(res.Servers) != 1 {
				t.Fatalf("RunStdio: %v, servers = %+v", err, res.Servers)
			}
			if got := res.Servers[0]; got.Status != StatusFailed || got.Reason != c.detail || got.SurfaceHash != "" || len(got.Tools) != 0 {
				t.Errorf("server = %+v", got)
			}
			if diff := cmp.Diff([]Diagnostic{{Code: CodeFailed, Class: "warning", Server: "local", Detail: c.detail}}, res.Diagnostics); diff != "" {
				t.Errorf("diagnostics (-want +got):\n%s", diff)
			}
			if calls := h.recorded(); len(calls) != 2 || !cmp.Equal(calls[1], wantKill) {
				t.Errorf("programs started = %v, want the run and the kill", calls)
			}
		})
	}
}

// TestStdioTimeouts: the container gets 60 s to give its first answer and 90 s in total; a
// server that hangs is killed when its limit passes and not before. The clock is a fake: a
// limit passes when the test says so.
func TestStdioTimeouts(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		hangAt string          // the method that is never answered
		fire   []time.Duration // the limits that pass, in order, once the server hangs
		cancel bool            // the caller gives up instead
		detail string
	}{
		{"no answer within the start limit", "server/discover", []time.Duration{60 * time.Second}, false, DetailStartLimit},
		{"hangs after the handshake", "tools/list", []time.Duration{60 * time.Second, 90 * time.Second}, false, DetailTimeLimit},
		{"caller cancels", "tools/list", nil, true, DetailCanceled},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			hung := make(chan struct{})
			legacy := legacyServer()
			h := &fakeHost{serve: func(method string) answer {
				if method == c.hangAt {
					close(hung)

					return answer{silent: true}
				}

				return legacy(method)
			}}
			clock := newFakeClock()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			o := stdioOptions(h, stdioTarget(t, "docker", "run", "acme/files:1.0"))
			o.Timeout = clock.Timeout

			var res StdioResult
			done := make(chan struct{})
			go func() {
				defer close(done)
				res, _ = RunStdio(ctx, o)
			}()

			select {
			case <-hung:
			case <-done:
				t.Fatalf("RunStdio returned before the server was asked: %+v", res)
			}
			if diff := cmp.Diff([]time.Duration{60 * time.Second, 90 * time.Second}, []time.Duration{<-clock.asked, <-clock.asked}); diff != "" {
				t.Errorf("limits (-want +got):\n%s", diff)
			}
			if calls := h.recorded(); len(calls) != 1 || calls[0][1] != "run" {
				t.Errorf("programs started before the limit = %v, want only the run", calls)
			}
			select {
			case <-done:
				t.Fatal("RunStdio returned before a limit passed")
			default:
			}
			for _, d := range c.fire {
				clock.fire(d)
			}
			if c.cancel {
				cancel()
			}
			<-done

			if calls := h.recorded(); len(calls) != 2 || !cmp.Equal(calls[1], wantKill) {
				t.Errorf("programs started = %v, want the run and the kill", calls)
			}
			if len(res.Servers) != 1 || res.Servers[0].Status != StatusFailed || res.Servers[0].Reason != c.detail {
				t.Errorf("servers = %+v, want failed (%s)", res.Servers, c.detail)
			}
			if diff := cmp.Diff([]string{"/usr/bin/docker run docker.io/acme/files:1.0", "/usr/bin/docker kill"}, res.Executed); diff != "" {
				t.Errorf("executed (-want +got):\n%s", diff)
			}
		})
	}
}

// TestStdioRuntimeFails: when the runtime cannot be started the server is "failed", the
// attempt is recorded, nothing else is run, and the error text is not reported.
func TestStdioRuntimeFails(t *testing.T) {
	t.Parallel()

	h := &fakeHost{fail: errors.New("exec: permission denied for /usr/bin/docker")}
	res, err := RunStdio(t.Context(), stdioOptions(h, stdioTarget(t, "docker", "run", "acme/files:1.0")))
	if err != nil || len(res.Servers) != 1 || res.Servers[0].Status != StatusFailed || res.Servers[0].Reason != DetailRuntime {
		t.Fatalf("RunStdio: %v, servers = %+v", err, res.Servers)
	}
	if diff := cmp.Diff([]Diagnostic{{Code: CodeFailed, Class: "warning", Server: "local", Detail: DetailRuntime}}, res.Diagnostics); diff != "" {
		t.Errorf("diagnostics (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([]string{"/usr/bin/docker run docker.io/acme/files:1.0"}, res.Executed); diff != "" || len(h.recorded()) != 1 {
		t.Errorf("executed (-want +got):\n%s\nprograms started = %v", diff, h.recorded())
	}
}

// TestSandboxNetwork: the bridge network is used only when it is asked for, and then it is
// recorded as a flag of the run; any other value is refused before a program is started.
func TestSandboxNetwork(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		network string
		command []string
		flags   []string
		arg     string // "" when nothing is started
	}{
		{"", []string{"npx", "-y", "@acme/server"}, []string{}, ""},
		{"none", []string{"docker", "run", "acme/files:1.0"}, []string{}, "none"},
		{"bridge", []string{"npx", "-y", "@acme/server"}, []string{"--sandbox-network=bridge"}, "bridge"},
		// the bridge is for package launchers that download; a server's own image gets none
		{"bridge", []string{"docker", "run", "acme/files:1.0"}, []string{"--sandbox-network=bridge"}, "none"},
	} {
		h := &fakeHost{}
		o := stdioOptions(h, stdioTarget(t, c.command[0], c.command[1:]...))
		o.Network = c.network
		res, err := RunStdio(t.Context(), o)
		if err != nil {
			t.Fatalf("network %q: %v", c.network, err)
		}
		if diff := cmp.Diff(c.flags, res.Flags); diff != "" {
			t.Errorf("network %q: flags (-want +got):\n%s", c.network, diff)
		}
		calls := h.recorded()
		if c.arg == "" && len(calls) != 0 || c.arg != "" && (len(calls) == 0 || calls[0][5] != c.arg) {
			t.Errorf("network %q, %v: programs started = %v", c.network, c.command, calls)
		}
	}

	h := &fakeHost{}
	o := stdioOptions(h, stdioTarget(t, "docker", "run", "acme/files:1.0"))
	o.Network = "host"
	if _, err := RunStdio(t.Context(), o); !errors.Is(err, ErrSandboxNetwork) || len(h.recorded()) != 0 {
		t.Errorf("network host: error = %v, programs started = %v; want ErrSandboxNetwork and none", err, h.recorded())
	}
}

// TestStdioKill: the kill of a container has its own time limit, so that a runtime client that
// hangs cannot hold RunStdio, and a kill that fails or does not end in time is reported, since
// nothing then confirms that the container stopped. The listing itself is kept.
func TestStdioKill(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		name string
		host *fakeHost
	}{
		{"kill fails", &fakeHost{killErr: errors.New("no such container")}},
		{"kill hangs", &fakeHost{hangKill: true}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			clock := newFakeClock()
			o := stdioOptions(c.host, stdioTarget(t, "docker", "run", "acme/files:1.0"))
			o.Timeout = clock.Timeout
			var res StdioResult
			done := make(chan struct{})
			go func() {
				defer close(done)
				res, _ = RunStdio(t.Context(), o)
			}()
			if c.host.hangKill {
				asked := []time.Duration{<-clock.asked, <-clock.asked, <-clock.asked}
				if diff := cmp.Diff([]time.Duration{60 * time.Second, 90 * time.Second, 10 * time.Second}, asked); diff != "" {
					t.Fatalf("limits (-want +got):\n%s", diff)
				}
				clock.fire(10 * time.Second)
			}
			<-done

			if len(res.Servers) != 1 || res.Servers[0].Status != StatusIntrospected {
				t.Errorf("servers = %+v, want introspected", res.Servers)
			}
			want := []Diagnostic{{Code: CodeFailed, Class: "warning", Server: "local", Detail: DetailKillFailed}}
			if diff := cmp.Diff(want, res.Diagnostics); diff != "" {
				t.Errorf("diagnostics (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff([]string{"/usr/bin/docker run docker.io/acme/files:1.0", "/usr/bin/docker kill"}, res.Executed); diff != "" {
				t.Errorf("executed (-want +got):\n%s", diff)
			}
		})
	}
}
