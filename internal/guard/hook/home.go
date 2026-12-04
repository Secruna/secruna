// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/secrets"
)

// redirectVar is the one variable the hook compares with its --home. It and
// HOME, USERPROFILE and XDG_* are never used to locate state, policy, keys or
// the event log (guard-runtime §2.1 rule 5, SEC-21, ADR 0023).
const redirectVar = "SECRUNA_HOME"

// maxFindingPath is the schema limit of tamper.findings[].path.
const maxFindingPath = 4096

// envRedirect reports whether the SECRUNA_HOME of the hook's environment names
// another directory than home, the --home of the registration, and returns its
// normalised value. Unset or empty is no redirect; a relative value always is.
func envRedirect(env func(string) string, home string) (string, bool) {
	v := env(redirectVar)
	if v == "" {
		return "", false
	}
	v = filepath.Clean(v)
	if !filepath.IsAbs(v) {
		return v, true
	}
	h := filepath.Clean(home)
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		return v, !strings.EqualFold(v, h) // case-insensitive file systems by default
	}
	return v, v != h
}

// recordEnvRedirect appends guard.tamper.detected with finding env_redirect,
// once per distinct value: a marker named by the value's digest under
// state/env-redirect is created after the record was appended. The decision
// is not affected; the hook continues with --home. A failure here records
// nothing more and is not a failure of the hook.
func recordEnvRedirect(ctx context.Context, env func(string) string, home string, envelope func() event.Envelope, appendRecord func(context.Context, event.Record) error) {
	value, redirected := envRedirect(env, home)
	if !redirected || ctx.Err() != nil {
		return
	}
	dir := filepath.Join(home, "state", "env-redirect")
	marker := filepath.Join(dir, conversationDigest(value)[:32])
	if info, err := os.Lstat(marker); err == nil && info.Mode().IsRegular() {
		return // already reported: do not repeat on every call
	}
	// Absent, unreadable or not a regular file: record. An unusable marker
	// repeats the finding on every call rather than silencing it.
	var set *secrets.Set
	path := set.Redact(value, secrets.FormLog)
	if len(path) > maxFindingPath {
		path = redirectVar
	}
	rec, err := event.NewTamperDetected(envelope(), schema.Tamper{Trigger: "hook", Findings: []schema.TamperFinding{{Client: "secruna", Path: path, Key: redirectVar, State: "env_redirect"}}})
	if err != nil || appendRecord(ctx, rec) != nil {
		return
	}
	if os.MkdirAll(dir, 0o700) != nil {
		return
	}
	f, err := os.OpenFile(marker, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: a digest-named file under the registration home.
	if err == nil {
		_ = f.Close()
	}
}
