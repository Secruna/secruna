// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/secruna/secruna/internal/guard/compile"
)

func generatedHooks() ([]byte, error) {
	b, err := json.MarshalIndent(struct {
		Hooks map[string]json.RawMessage `json:"hooks"`
	}{compile.ClaudePluginHooks()}, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode plugin hooks: %w", err)
	}
	return append(b, '\n'), nil
}

func main() {
	b, err := generatedHooks()
	if err == nil {
		// The plugin directory is committed; generation never creates an install.
		err = os.WriteFile("integrations/claude-plugin-guard/hooks/hooks.json", b, 0o600)
	}
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "pluginguard: generation failed")
		os.Exit(1)
	}
}
