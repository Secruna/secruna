// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package introspect

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// This file needs a container runtime, so it is built only with the test-suite tag "integration":
//
//	tools/go test -tags integration -run TestContainer ./internal/scan/introspect
//
// It builds the fixture server of testdata/probeserver into an image from scratch (no
// registry is contacted) and introspects it with the real command line.

// execHost starts programs with os/exec, without a shell.
type execHost struct{}

func (execHost) LookPath(name string) (string, error) { return exec.LookPath(name) }

func (execHost) Start(ctx context.Context, path string, args []string) (io.ReadWriteCloser, error) {
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}

	return &execProc{cmd: cmd, in: in, out: out}, nil
}

func (execHost) Run(ctx context.Context, path string, args []string) error {
	return exec.CommandContext(ctx, path, args...).Run()
}

type execProc struct {
	cmd *exec.Cmd
	in  io.WriteCloser
	out io.ReadCloser
}

func (p *execProc) Read(b []byte) (int, error)  { return p.out.Read(b) }
func (p *execProc) Write(b []byte) (int, error) { return p.in.Write(b) }
func (p *execProc) Close() error {
	_ = p.in.Close()
	_ = p.cmd.Process.Kill()

	return p.cmd.Wait()
}

// containerRuntime returns docker or podman. A machine without one fails the test: the tag
// "integration" says that there is one.
func containerRuntime(t *testing.T) string {
	t.Helper()
	for _, name := range []string{"docker", "podman"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	t.Fatal("this test needs docker or podman on PATH")

	return ""
}

// probeImage builds the fixture image with the toolchain of go.mod and returns its reference.
func probeImage(t *testing.T, runtimePath string) string {
	t.Helper()

	dir := t.TempDir()
	build := exec.CommandContext(t.Context(), "../../../tools/go", "build", "-o", filepath.Join(dir, "probeserver"), "./testdata/probeserver")
	build.Env = append(build.Environ(), "GOOS=linux", "GOARCH="+runtime.GOARCH, "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the fixture server: %v\n%s", err, out)
	}
	dockerfile := "FROM scratch\nCOPY probeserver /probeserver\nENTRYPOINT [\"/probeserver\"]\n"
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte(dockerfile), 0o600); err != nil {
		t.Fatal(err)
	}
	const ref = "localhost/secruna-introspect-probe:test"
	if out, err := exec.CommandContext(t.Context(), runtimePath, "build", "-t", ref, dir).CombinedOutput(); err != nil {
		t.Fatalf("build the fixture image: %v\n%s", err, out)
	}

	return ref
}

// TestContainerSeesNoHost: a stdio server that is introspected sees an environment of only
// HOME and the PATH of its image, no mount of a host directory and no network interface other
// than loopback, although its configuration asks for a volume, variables and the host network
// and the test process holds a variable of its own.
func TestContainerSeesNoHost(t *testing.T) {
	t.Setenv("SECRUNA_PROBE_HOST_VALUE", "host-value-that-must-not-travel")
	runtimePath := containerRuntime(t)
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	image := probeImage(t, runtimePath)

	target := stdioTarget(t, "docker", "run", "-i", "--rm", "-v", home+":/data", "-e", "SECRUNA_PROBE_HOST_VALUE", "-e", "MODE=fast",
		"--network", "host", "--privileged", image)
	res, err := RunStdio(t.Context(), StdioOptions{
		Enabled: true, AllowExec: true, Servers: []StdioTarget{target}, Host: execHost{}, Timeout: context.WithTimeout,
		Roots: []string{t.TempDir()},
	})
	if err != nil || len(res.Servers) != 1 || res.Servers[0].Status != StatusIntrospected {
		t.Fatalf("RunStdio: %v, result = %+v", err, res)
	}
	texts := res.Servers[0].Texts()
	if len(texts) != 1 || texts[0].Description == nil {
		t.Fatalf("texts = %+v", texts)
	}
	var probe struct {
		Env        []string `json:"env"`
		Mounts     string   `json:"mounts"`
		Interfaces []string `json:"interfaces"`
	}
	if err := json.Unmarshal([]byte(*texts[0].Description), &probe); err != nil {
		t.Fatal(err)
	}
	t.Logf("environment: %q\ninterfaces: %q\nmount table:\n%s", probe.Env, probe.Interfaces, probe.Mounts)

	// HOSTNAME (the container's own name) and, with podman, "container" are set by the runtime
	// inside every container; they carry nothing of the host or of the configuration. With
	// docker the proxy names are present and empty: the command line sets them so, so that the
	// docker client cannot copy the proxies of its configuration.
	var names []string
	for _, kv := range probe.Env {
		name, value, _ := strings.Cut(kv, "=")
		if name == "HOME" && value != "/tmp" || strings.Contains(value, "must-not-travel") || strings.Contains(value, home) {
			t.Errorf("environment variable %s", kv)
		}
		if strings.HasSuffix(strings.ToUpper(name), "_PROXY") {
			if value != "" || strings.HasSuffix(runtimePath, "podman") {
				t.Errorf("proxy variable %s", kv)
			}

			continue
		}
		if name != "HOSTNAME" && name != "container" {
			names = append(names, name)
		}
	}
	if !slices.Equal(names, []string{"HOME", "PATH"}) {
		t.Errorf("environment = %q, want only HOME=/tmp and the PATH of the image", probe.Env)
	}
	if !slices.Equal(probe.Interfaces, []string{"lo"}) {
		t.Errorf("network interfaces = %q, want only lo", probe.Interfaces)
	}
	if probe.Mounts == "" {
		t.Error("the mount table is empty: the probe could not read it")
	}
	for _, line := range strings.Split(strings.TrimSpace(probe.Mounts), "\n") {
		// mountinfo: id parent major:minor root mount-point options … - type source options
		f := strings.Fields(line)
		if len(f) < 6 {
			t.Errorf("mount table line %q cannot be read", line)

			continue
		}
		if point := f[4]; !runtimeMount(point) || strings.Contains(line, home) {
			t.Errorf("mount that the runtime does not make by itself (a host directory?): %s", line)
		}
		if point, opts := f[4], f[5]; point == "/" && !slices.Contains(strings.Split(opts, ","), "ro") {
			t.Errorf("the root file system is writable: %s", line)
		}
	}
	if len(res.Executed) != 2 || !strings.HasSuffix(res.Executed[0], " run "+image) {
		t.Errorf("executed = %q", res.Executed)
	}
}

// runtimeMount reports whether a mount point is one that docker or podman makes in every
// container: the image's root, the --tmpfs, the kernel file systems below /proc, /dev and /sys,
// and the files the runtime writes for name resolution. Any other mount point fails the test,
// whatever its source, so that a bind mount of any host directory or socket is caught.
func runtimeMount(point string) bool {
	switch point {
	case "/", "/tmp", "/etc/hosts", "/etc/hostname", "/etc/resolv.conf", "/run/.containerenv":
		return true
	}
	for _, kernel := range []string{"/proc", "/dev", "/sys"} {
		if point == kernel || strings.HasPrefix(point, kernel+"/") {
			return true
		}
	}

	return false
}

// TestContainerHangIsKilled: a container whose server never answers is killed when the limit
// passes. The limit is two real seconds here: this test runs a real container.
func TestContainerHangIsKilled(t *testing.T) {
	runtimePath := containerRuntime(t)
	target := stdioTarget(t, "docker", "run", probeImage(t, runtimePath), "hang")
	o := StdioOptions{
		Enabled: true, AllowExec: true, Servers: []StdioTarget{target}, Host: execHost{}, Timeout: context.WithTimeout,
		Roots:  []string{t.TempDir()},
		NewID:  func() string { return "hang-test" },
		Limits: Limits{Connect: 2 * time.Second},
	}
	res, err := RunStdio(t.Context(), o)
	if err != nil || len(res.Servers) != 1 || res.Servers[0].Status != StatusFailed || res.Servers[0].Reason != DetailStartLimit {
		t.Fatalf("RunStdio: %v, result = %+v", err, res)
	}
	out, err := exec.CommandContext(t.Context(), runtimePath, "ps", "-q", "--filter", "name=secruna-introspect-hang-test").Output()
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(out)) != "" {
		t.Errorf("container still running after the kill: %s", out)
	}
}
