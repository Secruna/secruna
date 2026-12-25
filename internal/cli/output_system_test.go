// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"path"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/engine"
)

// TestAssembleSystemFiles: every system location that the scan reads can be
// reported; an absolute path outside them gives no result.
func TestAssembleSystemFiles(t *testing.T) {
	assembleFile := func(name string) (string, error) {
		sc := scanned{res: engine.Result{
			Complete:    true,
			Units:       []engine.UnitResult{{ID: engine.UserUnit}},
			ConfigFiles: []engine.ConfigFile{{Unit: engine.UserUnit, Client: "codex", Scope: "managed", Path: name}},
		}}
		res, err := assemble(&scanFlags{scope: "user", failOn: "high"}, &sc, engine.Start{At: time.Unix(0, 0)}, 0, 0, Build{Version: "0.1.0"})

		return string(res.Inventory), err
	}

	tested := 0

	for _, row := range discover.Table() {
		p := row.Path.For(runtime.GOOS)
		if row.Base != discover.BaseSystem || row.NotRead != "" || p == "" {
			continue
		}

		tested++

		name := path.Clean(strings.NewReplacer("**", "a/b", "*", "a").Replace(p))

		want, err := json.Marshal(name)
		if err != nil {
			t.Fatal(err)
		}

		if inv, err := assembleFile(name); err != nil || !strings.Contains(inv, string(want)) {
			t.Errorf("%s: %v, inventory %s", name, err, inv)
		}
	}

	if tested == 0 {
		t.Fatal("no system location tested")
	}

	if _, err := assembleFile("/srv/elsewhere/config.toml"); err == nil {
		t.Error("an absolute path outside the system locations was reported")
	}
}
