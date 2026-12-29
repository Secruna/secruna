// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ruletest

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"go.yaml.in/yaml/v3"

	"github.com/secruna/secruna/pkg/schema"
)

type scanWalk struct {
	ExcludePaths []string `json:"exclude_paths"`
	MaxFileBytes int64    `json:"max_file_bytes"`
}

// applyScanYAML validates the override against the published schema, then
// applies only settings that both scan paths implement. Explicit empty
// lists are meaningful; two spellings of a list are refused as ambiguous.
func applyScanYAML(cfg *caseConfig) error {
	if cfg.ScanYAML.Kind == 0 {
		return nil
	}
	if cfg.ScanYAML.Kind != yaml.MappingNode {
		return errors.New("case.yaml: scan_yaml must be a mapping")
	}
	var values map[string]any
	if err := cfg.ScanYAML.Decode(&values); err != nil {
		return errors.New("case.yaml: scan_yaml cannot be decoded")
	}
	if _, ok := values["schema"]; !ok {
		values["schema"] = "secruna.scan-config/v1"
	}
	raw, err := json.Marshal(values)
	if err != nil || schema.Validate(schema.ScanConfigV1, raw) != nil {
		return errors.New("case.yaml: scan_yaml does not match secruna.scan-config/v1")
	}
	for key := range values {
		if !slices.Contains([]string{"schema", "trusted_hosts", "readonly_servers", "trusted_marketplaces", "accept_tag_pinning_for", "trusted_helpers", "walk"}, key) {
			return errors.New("case.yaml: scan_yaml contains an unsupported setting")
		}
	}
	if walk, ok := values["walk"].(map[string]any); ok {
		if _, present := walk["max_depth"]; present {
			return errors.New("case.yaml: scan_yaml.walk.max_depth is not supported by the engine")
		}
	}
	var decoded struct {
		TrustedHosts        []string `json:"trusted_hosts"`
		ReadonlyServers     []string `json:"readonly_servers"`
		TrustedMarketplaces []string `json:"trusted_marketplaces"`
		AcceptTagPinningFor []string `json:"accept_tag_pinning_for"`
		TrustedHelpers      []string `json:"trusted_helpers"`
		Walk                scanWalk `json:"walk"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return errors.New("case.yaml: scan_yaml cannot be decoded")
	}
	for _, list := range []struct {
		key string
		dst *[]string
		src []string
	}{
		{"trusted_hosts", &cfg.TrustedHosts, decoded.TrustedHosts},
		{"readonly_servers", &cfg.ReadonlyServers, decoded.ReadonlyServers},
		{"trusted_marketplaces", &cfg.TrustedMarketplaces, decoded.TrustedMarketplaces},
		{"accept_tag_pinning_for", &cfg.AcceptTagPinningFor, decoded.AcceptTagPinningFor},
	} {
		if _, present := values[list.key]; !present {
			continue
		}
		if *list.dst != nil {
			return fmt.Errorf("case.yaml: %s is also set in scan_yaml", list.key)
		}
		*list.dst = list.src
	}
	cfg.trustedHelpers, cfg.walk = decoded.TrustedHelpers, decoded.Walk
	return nil
}
