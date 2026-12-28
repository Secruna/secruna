// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// TestCommentsSurvive: set and unset change only the line of their key; the comments and the order of a
// hand-written file stay. A comment on the line of a removed setting goes with it.
func TestCommentsSurvive(t *testing.T) {
	t.Parallel()
	const file = "# my notes\n\n# about logs\nlog: # table\n    # why full\n    detail: full # for the audit\n    retention_days: 7\n# the end\n"
	for _, tc := range []struct{ name, before, key, value, want string }{
		{"replace", file, "log.detail", "minimal", header + strings.Replace(file, "detail: full", `detail: "minimal"`, 1)},
		{"replace quoted", "log: # a\n  detail: 'full' # b\n", "log.detail", "minimal", header + "log: # a\n  detail: \"minimal\" # b\n"},
		{"replace in a flow table", "# a\nlog: {detail: full, retention_days: 7} # b\n", "log.retention_days", "9", header + "# a\nlog: {detail: full, retention_days: 9} # b\n"},
		{"add between keys", file, "log.durability", "strict", header + strings.Replace(file, "audit\n", "audit\n    durability: \"strict\"\n", 1)},
		{"add before the first key", "log:\n  # days\n  retention_days: 7\n", "log.detail", "full", header + "log:\n  detail: \"full\"\n  # days\n  retention_days: 7\n"},
		{"add a table before", file, "control.scan_upload", "off", header + "# my notes\n\ncontrol:\n  scan_upload: \"off\"\n" + strings.TrimPrefix(file, "# my notes\n\n")},
		{"add a table after", "control:\n  scan_upload: on # a\n# b\n", "log.detail", "full", header + "control:\n  scan_upload: on # a\nlog:\n  detail: \"full\"\n# b\n"},
		{"add to comments only", "# a", "log.detail", "full", header + "# a\nlog:\n  detail: \"full\"\n"},
		{"add with windows line ends", "# a\r\nlog:\r\n  detail: full\r\n", "log.detail", "minimal", header + "# a\r\nlog:\r\n  detail: \"minimal\"\r\n"},
		{"remove", file, "log.retention_days", "", header + strings.Replace(file, "    retention_days: 7\n", "", 1)},
		{"remove the last key of a table", "# a\nlog: # b\n  # c\n  detail: full # d\n# e\n", "log.detail", "", header + "# a\n  # c\n# e\n"},
		{"remove an absent key", header + file, "control.scan_upload", "", header + file},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := Store{Path: filepath.Join(t.TempDir(), "config.yaml")}
			if err := os.WriteFile(s.Path, []byte(tc.before), 0o600); err != nil {
				t.Fatal(err)
			}
			var err error
			if tc.value == "" {
				err = s.Unset(t.Context(), tc.key)
			} else {
				err = s.Set(t.Context(), tc.key, tc.value)
			}
			if err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(s.Path)
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(tc.want, string(got)); diff != "" {
				t.Errorf("file (-want +got):\n%s", diff)
			}
		})
	}
}

// TestUneditableLayout: a layout that cannot be edited line by line is written in the canonical form, without its
// comments and with every value kept.
func TestUneditableLayout(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, before, key, value, want string }{
		{"flow table", "log: {detail: full} # a\n", "log.durability", "strict", header + "log:\n  detail: \"full\"\n  durability: \"strict\"\n"},
		{"escaped value", "log:\n  detail: \"\\x66ull\"\n", "log.detail", "minimal", header + "log:\n  detail: \"minimal\"\n"},
		{"complex key", "log:\n  ? detail\n  : full\n  retention_days: 7\n", "log.detail", "", header + "log:\n  retention_days: 7\n"},
	} {
		s := Store{Path: filepath.Join(t.TempDir(), "config.yaml")}
		if err := os.WriteFile(s.Path, []byte(tc.before), 0o600); err != nil {
			t.Fatal(err)
		}
		var err error
		if tc.value == "" {
			err = s.Unset(t.Context(), tc.key)
		} else {
			err = s.Set(t.Context(), tc.key, tc.value)
		}
		got, readErr := os.ReadFile(s.Path)
		if err != nil || readErr != nil {
			t.Fatalf("%s: %v %v", tc.name, err, readErr)
		}
		if diff := cmp.Diff(tc.want, string(got)); diff != "" {
			t.Errorf("%s (-want +got):\n%s", tc.name, diff)
		}
	}
}

// TestCommentsProperty: over random changes of a commented file, the values always equal a model, and no comment
// that stands on its own line is lost or repeated. Seeds are fixed, so a failure is reproducible.
func TestCommentsProperty(t *testing.T) {
	t.Parallel()
	const file = "# c1\n\n# c2\ncontrol:\n  # c3\n  scan_upload: off\n  # c4\n\n# c5\nlog:\n  # c6\n  detail: full\n  # c7\n  retention_days: 7\n  # c8\n# c9\n"
	for seed := range uint64(40) {
		r := rand.New(rand.NewPCG(seed, 0xc0)) //nolint:gosec // G404: a fixed seed keeps the property test reproducible; no security use.
		s := Store{Path: filepath.Join(t.TempDir(), "config.yaml")}
		if err := os.WriteFile(s.Path, []byte(file), 0o600); err != nil {
			t.Fatal(err)
		}
		model := map[string]string{"control.scan_upload": "off", "log.detail": "full", "log.retention_days": "7"}
		for step := range 20 {
			k := Keys()[r.IntN(len(Keys()))]
			var err error
			if r.IntN(2) == 0 {
				delete(model, k.Name)
				err = s.Unset(t.Context(), k.Name)
			} else {
				v := "9"
				if len(k.Values) > 0 {
					v = k.Values[r.IntN(len(k.Values))]
				}
				model[k.Name] = v
				err = s.Set(t.Context(), k.Name, v)
			}
			if err != nil {
				t.Fatalf("seed %d step %d: %v", seed, step, err)
			}
			got, err := s.read(t.Context())
			if err != nil {
				t.Fatalf("seed %d step %d: %v", seed, step, err)
			}
			if diff := cmp.Diff(model, got); diff != "" {
				t.Fatalf("seed %d step %d (-model +file):\n%s", seed, step, diff)
			}
			data, err := os.ReadFile(s.Path)
			if err != nil {
				t.Fatal(err)
			}
			for i := range 9 {
				if c := fmt.Sprintf("# c%d\n", i+1); strings.Count(string(data), c) != 1 {
					t.Fatalf("seed %d step %d: comment %q lost or repeated:\n%s", seed, step, c, data)
				}
			}
			if strings.Count(string(data), header) != 1 {
				t.Fatalf("seed %d step %d: header lost or repeated:\n%s", seed, step, data)
			}
		}
	}
}
