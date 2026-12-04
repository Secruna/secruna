// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"io/fs"
	"testing"
	"time"

	builtin "github.com/secruna/secruna/rules"
)

// FuzzRuleFile is the rule-file target of scan-engine §13.4:
// random rule YAML yields either a load error or a complete plan, never both,
// never neither and never a panic, within one second per input. The seeds are
// the built-in rule files and a few malformed documents.
func FuzzRuleFile(f *testing.F) {
	names, err := fs.Glob(builtin.Files, "SCN-*.yaml")
	if err != nil || len(names) == 0 {
		f.Fatalf("no built-in rule files to seed from: %v", err)
	}

	for _, name := range names {
		data, err := fs.ReadFile(builtin.Files, name)
		if err != nil {
			f.Fatalf("read %s: %v", name, err)
		}

		f.Add(data)
	}

	for _, seed := range []string{
		"", "{}", "[]", "schema: secruna.rule/v1\n", "a: &x [*x]\n", "--- a\n--- b\n", "a: {b: [c, {d: e}]}\n",
		"schema: secruna.rule/v1\nid: SCN-999\nmatch: {let: {a: {path: /x, equals: 1}}}\n",
	} {
		f.Add([]byte(seed))
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		start := time.Now()
		plan, err := Compile(data)

		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("Compile took %v", elapsed)
		}

		switch {
		case err != nil && plan != nil:
			t.Fatalf("Compile returned a plan and the error %v", err)
		case err != nil && err.Error() == "":
			t.Fatal("Compile returned an error without a message")
		case err == nil && (plan == nil || plan.Rule == nil):
			t.Fatalf("Compile returned no error and the incomplete plan %+v", plan)
		}
	})
}
