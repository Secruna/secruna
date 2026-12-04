// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// guardStatusSchema is the design copy of secruna.guard-status/v1; the published and embedded
// copies are split into their own task (see internal/guard/doctor/status_test.go).
const guardStatusSchema = "../../docs/schemas/guard-status-v1.schema.json"

// validateGuardStatus validates doc against guardStatusSchema (draft 2020-12), offline.
func validateGuardStatus(doc []byte) error {
	src, err := os.ReadFile(guardStatusSchema)
	if err != nil {
		return err
	}
	sdoc, err := jsonschema.UnmarshalJSON(bytes.NewReader(src))
	if err != nil {
		return err
	}
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	if err := c.AddResource("file:///guard-status-v1.schema.json", sdoc); err != nil {
		return err
	}
	sch, err := c.Compile("file:///guard-status-v1.schema.json")
	if err != nil {
		return err
	}
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(doc))
	if err != nil {
		return err
	}
	return sch.Validate(v)
}

// runGuardStatus runs guard status with args under a fresh HOME and returns the exit code and
// standard output.
func runGuardStatus(t *testing.T, args ...string) (int, string) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	var stdout, stderr bytes.Buffer
	code := ExitOK
	cmd := newGuardStatus(t.Context(), &stdout, &stderr, Build{Version: "0.0.0-test"}, &code)
	cmd.SetArgs(args)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	return code, stdout.String()
}

// TestGuardStatusWithoutInstallFailsClosed: without an install and a policy, guard status --json
// validates against secruna.guard-status/v1, reports the tamper check as not run, and exits 1.
func TestGuardStatusWithoutInstallFailsClosed(t *testing.T) {
	code, out := runGuardStatus(t, "--json")
	if code != ExitFindings {
		t.Fatalf("exit %d, want %d:\n%s", code, ExitFindings, out)
	}
	if err := validateGuardStatus([]byte(out)); err != nil {
		t.Fatalf("does not validate: %v\n%s", err, out)
	}
	for _, want := range []string{`"status": "not_checked"`, `"hook": "not_installed"`, `"gaps": [`, `"scan_only"`} {
		if !strings.Contains(out, want) {
			t.Errorf("no %s in:\n%s", want, out)
		}
	}
	code, out = runGuardStatus(t)
	if code != ExitFindings || !strings.Contains(out, "not supported by Guard (Scan only)") || !strings.Contains(out, "not checked") {
		t.Fatalf("text form, exit %d:\n%s", code, out)
	}
}

// TestGuardStatusNeedsNoNetwork is the portable half of acceptance criterion 4: guard_status.go
// and every repository package it imports reach no network package (net, net/http, crypto/tls);
// only local state is read. The Linux half runs the command in an empty network namespace
// (guard_status_netns_linux_test.go, build tag netns).
func TestGuardStatusNeedsNoNetwork(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "guard_status.go", nil, parser.ImportsOnly)
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"list", "-deps"}
	for _, imp := range file.Imports {
		path, _ := strconv.Unquote(imp.Path.Value)
		if strings.HasPrefix(path, "github.com/secruna/secruna/") || !strings.Contains(path, ".") {
			args = append(args, path)
		}
	}
	out, err := exec.CommandContext(t.Context(), "../../tools/go", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v: %s", err, out)
	}
	for dep := range strings.FieldsSeq(string(out)) {
		if dep == "net" || dep == "net/http" || dep == "crypto/tls" || strings.HasPrefix(dep, "golang.org/x/net") {
			t.Errorf("the status path imports %s", dep)
		}
	}
}
