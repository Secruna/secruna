// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/guard/state"
)

// TestGuardInitProjectInertUntilTrusted: the policy that guard init --scope project writes has no
// trust entry and takes no part in a decision; after the person trusts that file it does.
func TestGuardInitProjectInertUntilTrusted(t *testing.T) {
	// The user layer is not the baseline template: two layers that both define the scope
	// temp_items of the tuned baseline are refused (POL-E024).
	f := newExplainFixture(t, currentPolicy(t))
	var stdout, stderr bytes.Buffer
	opts := guardInitOptions{Template: "baseline", Scope: "project", Home: f.dev.Home, Dir: f.repo, Now: f.dev.Now}
	if code := guardInit(t.Context(), opts, &stdout, &stderr); code != ExitOK || !strings.Contains(stdout.String(), "secruna guard trust ") {
		t.Fatalf("exit %d, stderr %q:\n%s", code, stderr.String(), stdout.String())
	}
	root, err := state.NormaliseRoot(f.repo)
	if err != nil {
		t.Fatal(err)
	}
	store := state.TrustStore{Home: f.dev.Home, Now: f.dev.Now, Log: func(context.Context, string, string, string) error { return nil }}
	if _, found, err := store.Lookup(t.Context(), root); err != nil || found {
		t.Fatalf("trust entry after guard init: found %v, %v", found, err)
	}
	const rule = "repo/installs-ask"
	code, before, errs := explain(t, f, "--shell", "brew install jq")
	if code != ExitOK || strings.Contains(before, rule) {
		t.Fatalf("untrusted: exit %d, stderr %q; the repository policy takes part:\n%s", code, errs, before)
	}
	written, err := os.ReadFile(state.PolicyPath(f.repo))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Trust(t.Context(), root, "", written, state.TrustLint{}); err != nil {
		t.Fatal(err)
	}
	if code, after, errs := explain(t, f, "--shell", "brew install jq"); code != ExitOK || !strings.Contains(after, rule) {
		t.Fatalf("trusted: exit %d, stderr %q; the trace lacks %s:\n%s", code, errs, rule, after)
	}
}
