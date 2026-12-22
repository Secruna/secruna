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
