// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/secruna/secruna/internal/guard/apply"
	"github.com/secruna/secruna/internal/guard/doctor"
	"github.com/secruna/secruna/internal/platform/paths"
)

// VerificationOf exposes verificationOf to the external tests.
func VerificationOf(client string, lines []doctor.Line) apply.Verification {
	return verificationOf(client, lines)
}

// ApplyBinary installs the hooks of the binary exe into Claude Code at user scope and verifies them as guard apply
// does, without a confirmation. guard apply itself registers the running program, which in a test is the test binary.
func ApplyBinary(ctx context.Context, home, exe, version string, now func() time.Time) (apply.Result, error) {
	resolver, err := paths.FromProcess()
	if err != nil {
		return apply.Result{}, err
	}
	compiled, err := compilePolicy(filepath.Join(home, "policy.yaml"))
	if err != nil {
		return apply.Result{}, err
	}
	plans, err := compileApplyPlans(guardApplyFlags{clients: []string{"claude-code"}, scope: "user"}, compiled, resolver,
		applyTarget{goos: runtime.GOOS, stateHome: home, exe: exe}, map[string]string{"claude-code": version})
	if err != nil {
		return apply.Result{}, err
	}
	return apply.Apply(ctx, apply.Options{
		Home: home, StateHome: home, Version: "0.1.0", Now: now, NewID: newInstallID, Verify: verifyWithDoctor(home, now),
		Binary: apply.Binary{Path: exe, SHA256: "sha256:" + strings.Repeat("0", 64)},
	}, plans)
}

// WithSystem returns ctx carrying the identity and the file-system root prefix that guard apply --scope system uses
// in place of this process's identity and the real system directories.
func WithSystem(ctx context.Context, id apply.Identity, root string) context.Context {
	s := systemSeam{id: id, root: root}
	s.now = func() time.Time { return time.Date(2026, 11, 22, 14, 30, 58, 0, time.UTC) }
	s.newID = func() string { return "ins_01m81tnknme00r000000000001" }
	s.chown = func(path string, uid, gid int) error {
		if os.Geteuid() == 0 {
			return os.Lchown(path, uid, gid)
		}
		return nil
	}
	return context.WithValue(ctx, systemKey{}, s)
}

// WithManagedReaders returns ctx, which WithSystem made, with the property list converter and the registry query that
// guard apply --scope system uses in place of plutil and reg.exe.
func WithManagedReaders(ctx context.Context, plist func(context.Context, string) ([]byte, error), registry func(context.Context) ([]byte, error)) context.Context {
	s, _ := ctx.Value(systemKey{}).(systemSeam)
	s.plist, s.registry = plist, registry
	return context.WithValue(ctx, systemKey{}, s)
}

// WithExecutable returns ctx with the binary that guard apply registers and verifies in place of the running one.
func WithExecutable(ctx context.Context, path string) context.Context {
	return context.WithValue(ctx, executableKey{}, path)
}

// DoctorPolicy is check 5 of guard doctor for the working directory cwd, without a system policy.
func DoctorPolicy(ctx context.Context, home, version, cwd string) doctor.Result {
	return checkDoctorPolicy(ctx, home, version, "", cwd)
}
