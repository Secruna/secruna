// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/policy/gen"
)

// Bounds of gen-policy's flags: far above PR-37's 200 rules, 20 scopes and 50 servers, low
// enough that a typing error cannot produce a document the hook would refuse by size.
const (
	maxRules   = 5000
	maxScopes  = 1000
	maxServers = 1000
)

// genPolicyCmd is `benchhook gen-policy --rules 200 --scopes 20 --mcp-servers 50 [--out FILE]`
// (guard-runtime §20.1 item 1). It writes nothing unless the policy validates.
func genPolicyCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("gen-policy", flag.ContinueOnError)
	fs.SetOutput(stderr)
	rules := fs.Int("rules", 200, "number of rules")
	scopes := fs.Int("scopes", 20, "number of custom scopes")
	servers := fs.Int("mcp-servers", 50, "number of MCP servers")
	out := fs.String("out", "-", "file to write; - is standard output")

	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return exitUsage
	}

	data, err := genPolicy(*rules, *scopes, *servers)
	if err != nil {
		return fail(stderr, exitUsage, "gen-policy: %v", err)
	}

	if *out == "-" {
		if _, err := stdout.Write(data); err != nil {
			return exitInternal
		}

		return exitOK
	}

	if err := os.WriteFile(*out, data, 0o600); err != nil {
		return fail(stderr, exitInternal, "gen-policy: cannot write the output file")
	}

	return exitOK
}

// genPolicy returns the benchmark policy of pkg/policy/gen (rule mix 40 % shell, 20 % path,
// 15 % MCP, 10 % host, 10 % args_match, 5 % command_regex), after checking it with the stages
// of guard validate as the user layer the hook reads. Equal numbers give equal bytes.
func genPolicy(rules, scopes, servers int) ([]byte, error) {
	switch {
	case rules < 1 || rules > maxRules:
		return nil, fmt.Errorf("--rules must be between 1 and %d", maxRules)
	case scopes < 1 || scopes > maxScopes:
		return nil, fmt.Errorf("--scopes must be between 1 and %d", maxScopes)
	case servers < 1 || servers > maxServers:
		return nil, fmt.Errorf("--mcp-servers must be between 1 and %d", maxServers)
	}

	data, err := excludeGuard(gen.Policy(rules, scopes, servers))
	if err != nil {
		return nil, err
	}

	res := policy.Validate([]policy.Input{{Data: data, File: "policy.yaml", Layer: policy.LayerUser}}, policy.CheckOptions{})
	if !res.Valid {
		return nil, fmt.Errorf("the generated policy does not validate: %d errors, %d failed tests", res.Errors, res.TestsFailed)
	}

	return data, nil
}

// excludeGuard adds `path_not_in: [guard]` to every path rule of the generated policy that does
// not block. The hook reads a home's policy as the user layer, where such a rule relaxes the
// final self-protection rule (POL-E031) and the whole policy is refused (`policy.invalid`), so
// the hook would answer every call by failing closed. The matcher mix is unchanged. This is a
// deliberate deviation from reusing pkg/policy/gen as is.
func excludeGuard(data []byte) ([]byte, error) {
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, errors.New("the generator produced no document")
	}

	list, _ := doc["rules"].([]any) // absent: no rule to change
	for _, r := range list {
		rule, _ := r.(map[string]any)
		when, _ := rule["when"].(map[string]any)

		if when == nil || rule["then"] == "blocked" || when["path_not_in"] != nil {
			continue
		}

		if when["path_in"] != nil || when["path_any_in"] != nil || when["path_glob"] != nil {
			when["path_not_in"] = []string{"guard"}
		}
	}

	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, errors.New("the generated policy does not encode")
	}

	return append(out, '\n'), nil
}
