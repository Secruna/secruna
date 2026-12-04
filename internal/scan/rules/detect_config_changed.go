// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"context"
	"errors"
	"slices"

	"github.com/secruna/secruna/internal/scan/model"
)

// ConfigChanged is the config_changed detector of SCN-710 (scan-engine
// §4.12, §10.1; ADR 0021): one hit per --config-changed path, the scan
// configuration files that differ between the base and the head commit of a
// pull request. The subject is the unit header node (target repo). Scan does
// not compute the difference; the GitHub Action does.
type ConfigChanged struct{}

// Name implements Detector.
func (ConfigChanged) Name() string { return "config_changed" }

// Version implements Detector.
func (ConfigChanged) Version() int { return 1 }

// Kinds implements Detector.
func (ConfigChanged) Kinds() []string { return []string{"unit"} }

// CheckParams implements Detector.
func (ConfigChanged) CheckParams(params map[string]any, _ DataLists) error {
	if len(params) != 0 {
		return errors.New("rules: config_changed accepts no params")
	}
	return nil
}

// Detect implements Detector. Paths are reported once each in path order. A
// unit without its header node cannot carry the finding: it is not assessed,
// never "no finding".
func (ConfigChanged) Detect(_ context.Context, in DetectInput) (DetectOutput, error) {
	paths := slices.Compact(slices.Sorted(slices.Values(in.ConfigChanged)))
	if len(paths) == 0 {
		return DetectOutput{}, nil
	}
	subject := -1
	if in.Nodes != nil {
		subject = slices.IndexFunc(in.Nodes.Nodes(), func(n model.Node) bool { return n.Kind == "unit" })
	}
	if subject < 0 {
		return DetectOutput{Unassessed: []Unassessed{{Reason: reasonUnsupported, Detail: "no unit node"}}}, nil
	}
	out := DetectOutput{Hits: make([]DetectHit, 0, len(paths))}
	for _, p := range paths {
		out.Hits = append(out.Hits, DetectHit{
			Subject: subject, Location: Location{Path: p},
			Evidence: map[string]model.Value{"path": model.NewString(p, "", model.Loc{})},
		})
	}
	return out, nil
}
