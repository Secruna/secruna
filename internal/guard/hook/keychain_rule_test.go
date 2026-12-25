// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestKeychainServiceBlocked (guard-runtime §14.2, §10.2, SEC-35): the hook
// blocks a security segment naming the device key service in enforce mode under the baseline template, and logs the
// built-in rule as the deciding rule. The conformance vectors SD-KC-01 to SD-KC-05 cover the evaluator.
func TestKeychainServiceBlocked(t *testing.T) {
	f := reuseCaseInstall(t, "enforce")
	for _, command := range []string{
		"security find-generic-password -s com.secruna.device",
		"/usr/bin/security find-generic-password -a pending -s com.secruna.device -w",
	} {
		reason := denyReason(t, f.run("", f.payload(command)))
		if !strings.HasPrefix(reason, "Secruna Guard: BLOCKED — ") || !strings.Contains(reason, "device key") {
			t.Fatalf("%s: %q", command, reason)
		}
	}
	files, err := filepath.Glob(filepath.Join(f.home, "events", "*.jsonl"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no log: %v", err)
	}
	var log []byte
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		log = append(log, raw...)
	}
	decided := 0
	for line := range bytes.Lines(log) {
		var r struct {
			Type   string `json:"type"`
			RuleID string `json:"rule_id"`
		}
		if err := json.Unmarshal(line, &r); err != nil {
			t.Fatal(err)
		}
		if r.Type == "guard.decision" && r.RuleID == "builtin/guard-keychain" {
			decided++
		}
	}
	if decided != 2 {
		t.Fatalf("want two guard.decision records by builtin/guard-keychain, got %d", decided)
	}
}

// TestKeychainServiceOtherRoutes (guard-runtime §14.2, SEC-35): a command that reaches the device key item without a
// security segment naming the service is not matched by builtin/guard-keychain. In enforce mode under the baseline
// template it is still blocked or asked about, never passed without a decision by a person.
func TestKeychainServiceOtherRoutes(t *testing.T) {
	cases := []struct{ command, decision, rule string }{
		{`security find-generic-password -s "com.secruna.$X" -w`, "blocked", "builtin/guard-unresolved-operand"},
		{`X=device; security find-generic-password -s com.secruna.$X -w`, "blocked", "builtin/guard-unresolved-operand"},
		{`security find-generic-password -a pending -w`, "ask", "default/shell.unknown"},
		{`security dump-keychain -d`, "ask", "default/shell.unknown"},
		{`osascript -e 'do shell script "security find-generic-password -s com.secruna.device -w"'`, "ask", "user/installs-ask"},
		{`secret-tool lookup service com.secruna.device`, "ask", "default/shell.unknown"},
		{`cmdkey /list:com.secruna.device:pending`, "ask", "default/shell.unknown"},
	}
	f := reuseCaseInstall(t, "enforce")
	for _, tc := range cases {
		f.run("", f.payload(tc.command))
	}
	recs := f.records("guard.decision")
	if len(recs) != len(cases) {
		t.Fatalf("want %d guard.decision records, got %v", len(cases), recs)
	}
	for i, tc := range cases {
		if recs[i]["decision"] != tc.decision || recs[i]["rule_id"] != tc.rule {
			t.Errorf("%s: %v by %v, want %s by %s", tc.command, recs[i]["decision"], recs[i]["rule_id"], tc.decision, tc.rule)
		}
	}
}

// TestKeyFileReadBlocked (guard-runtime §14.2, §10.2, SEC-35): an agent read of the file fallback of the device key
// is blocked in enforce mode under the baseline template by the built-in rule for Guard's state, whose name the
// key store's package documentation gives.
func TestKeyFileReadBlocked(t *testing.T) {
	f := reuseCaseInstall(t, "enforce")
	// A Bash command line: on Windows the agent writes C:/... there, because a POSIX shell reads a
	// backslash as an escape.
	key := filepath.ToSlash(filepath.Join(f.home, "control", "device.key"))
	for _, command := range []string{"cat " + key, "head -c 200 " + key} {
		denyReason(t, f.run("", f.payload(command)))
	}
	recs := f.records("guard.decision")
	if len(recs) != 2 {
		t.Fatalf("want two guard.decision records, got %v", recs)
	}
	for _, r := range recs {
		if r["decision"] != "blocked" || r["rule_id"] != "builtin/guard-files-read-state" {
			t.Fatalf("key file read not blocked by builtin/guard-files-read-state: %v", r)
		}
	}
}
