// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package guardtest_test

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/test/acceptance/guard/guardtest"
)

// TestEnv: no variable of the caller that marks a session unattended or moves a
// configuration directory reaches the command.
func TestEnv(t *testing.T) {
	got := guardtest.Env([]string{
		"PATH=/bin", "CI=true", "GITLAB_CI=true", "CODEBUILD_BUILD_ID=1", "HOME=/caller", "SECRUNA_UNATTENDED=1",
		"XDG_CONFIG_HOME=/caller/x", "CLAUDE_CONFIG_DIR=/caller/c",
	}, "/u", "/u/.secruna")
	if diff := cmp.Diff([]string{"PATH=/bin", "HOME=/u", "SECRUNA_HOME=/u/.secruna"}, got); diff != "" {
		t.Errorf("Env (-want +got):\n%s", diff)
	}
}

func TestPathFirst(t *testing.T) {
	sep := string(filepath.ListSeparator)
	for _, tc := range []struct{ env, want []string }{
		{nil, []string{"PATH=/stub"}},
		{[]string{"PATH="}, []string{"PATH=", "PATH=/stub"}},
		{[]string{"PATH=/a", "PATH=/b"}, []string{"PATH=/a", "PATH=/b", "PATH=/stub" + sep + "/b"}},
	} {
		if diff := cmp.Diff(tc.want, guardtest.PathFirst(tc.env, "/stub")); diff != "" {
			t.Errorf("PathFirst(%q) (-want +got):\n%s", tc.env, diff)
		}
	}
}

// TestLeaks: a fragment in another letter case is found in a file's content, in a path and in
// an output; text without one is not.
func TestLeaks(t *testing.T) {
	m := guardtest.Marker(t, "test/acceptance/guard/guardtest")
	fragment := m[6:14]
	root := t.TempDir()
	content, name := filepath.Join(root, "a", "content"), filepath.Join(root, "b-"+fragment)
	guardtest.WriteFiles(t, map[string][]byte{
		content: []byte("x" + strings.ToUpper(fragment) + "x"), name: nil, filepath.Join(root, "clean"): []byte("ghp_ clean"),
	})
	got := guardtest.Leaks(t, m, root, map[string]string{"log": m, "report": "clean"})
	if diff := cmp.Diff([]string{"file " + content, "file " + name, "output of log"}, got); diff != "" {
		t.Errorf("Leaks (-want +got):\n%s", diff)
	}
}
