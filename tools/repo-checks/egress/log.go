// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"context"
	"fmt"
	"slices"
	"strings"
)

// Run separately from suite so an accidentally omitted execution loop cannot
// report success using only the help discovery's zero-connection lines.
func verifyLog(ctx context.Context, privacy, path string) error {
	doc, err := readBounded(ctx, privacy)
	if err != nil {
		return err
	}
	rows, err := parsePrivacy(doc)
	if err != nil {
		return err
	}
	if err := documented(rows, otherInvocations); err != nil {
		return err
	}
	if err := documented(rows, hookRow); err != nil {
		return err
	}
	log, err := readBounded(ctx, path)
	if err != nil {
		return err
	}
	lines := strings.Split(strings.TrimSpace(log), "\n")
	keys := make([]string, 0, len(rows))
	for key := range rows {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		if key == hookRow {
			if err := verifyHookLog(lines); err != nil {
				return err
			}
			if err := verifyHookRoute(lines); err != nil {
				return err
			}
			continue
		}
		commands, err := cases(key)
		if err != nil {
			return err
		}
		note := ""
		if key == "feed update" || proxied(key) {
			note = proxyNote("recording")
		}
		for _, command := range commands {
			name := "secruna " + strings.Join(command.args, " ")
			if !slices.Contains(lines, "case: "+name+": "+executionNote(command)) {
				return fmt.Errorf("missing execution trace: %s", name)
			}
			if !slices.Contains(lines, "case: "+name+": 0 connections"+note) {
				return fmt.Errorf("missing command trace: %s", name)
			}
			if proxied(key) && !slices.Contains(lines, "case: "+name+": recorded hosts none") {
				return fmt.Errorf("missing proxy recording: %s", name)
			}
		}
		if key != "feed update" {
			continue
		}
		found := false
		for _, line := range lines {
			hosts, ok := strings.CutPrefix(line, "secruna feed update: recorded hosts ")
			if !ok {
				continue
			}
			hosts, ok = strings.CutSuffix(hosts, " (documented)")
			if !ok {
				return fmt.Errorf("invalid feed recording")
			}
			if err := checkHosts(strings.Split(hosts, ", "), rows[key]); err != nil {
				return err
			}
			found = true
		}
		if !found {
			return fmt.Errorf("missing feed host recording")
		}
	}
	return nil
}
