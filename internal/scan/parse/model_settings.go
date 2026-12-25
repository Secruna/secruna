// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"context"
	"path"
	"strconv"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
)

// codexProfileSuffix ends a Codex profile file name: <profile>.config.toml.
const codexProfileSuffix = ".config.toml"

// settingsResult is the settings node of one file, or nil and the
// diagnostics when the file did not parse into a document.
type settingsResult struct {
	node  *model.Node
	diags []Diagnostic
}

// modelSettings builds the settings node of a settings file (scan-engine
// §3.4): doc is the whole parsed document as a map, or only the kept keys
// when f.Keys is set (§2.9, producer rule 5); profile is the Codex profile
// name or null. A file that does not parse, whose format is not toml, json or
// jsonc, or whose root is not a table or object, yields no node.
func modelSettings(ctx context.Context, u UnitInput, f FileInput) settingsResult {
	in := Input{Unit: u.ID, Path: f.Path, Data: f.Data}
	var doc model.Value
	var diags []Diagnostic
	switch f.Format {
	case "toml":
		var t *TOMLDoc
		if t, diags = TOML(ctx, in); t == nil {
			return settingsResult{diags: diags}
		}
		root := t.Root
		if len(f.Keys) > 0 {
			allowed := keptKeys(f.Keys)
			// Filter before model conversion; keep whole subtrees in source order.
			filtered := &TOMLValue{Kind: TOMLTable, Span: root.Span}
			for _, m := range root.Members {
				if allowed.members[m.Name] != nil {
					filtered.Members = append(filtered.Members, m)
				}
			}
			root = filtered
		}
		doc = tomlValue(root, "")
	case "json", "jsonc":
		var tree *Tree
		if len(f.Keys) > 0 {
			var r *Restricted
			if r, diags = readAllowList(ctx, in, keptKeys(f.Keys)); r != nil {
				tree = r.Tree
			}
		} else {
			tree, diags = JSONC(ctx, in)
		}
		if tree == nil {
			return settingsResult{diags: diags}
		}
		if tree.Root.Kind != KindObject {
			l := Location{Unit: u.ID, Path: f.Path, Line: tree.Root.Start.Line, Column: tree.Root.Start.Column}
			return settingsResult{diags: append(diags, NewDiagnostic(CodeParseError, l, "root is not an object"))}
		}
		doc = object(tree.Root)
	default:
		return settingsResult{diags: []Diagnostic{NewDiagnostic(CodeParseError, Location{Unit: u.ID, Path: f.Path}, "settings format has no parser")}}
	}
	profile := model.NewNull(model.Loc{})
	if name, ok := strings.CutSuffix(path.Base(f.Path), codexProfileSuffix); f.Client == "codex" && ok && name != "" {
		profile = str(name)
	}
	n := commonNode(u, f, KindSettings)
	n.Fields = []model.Member{{Key: "doc", Value: doc}, {Key: "profile", Value: profile}}
	return settingsResult{node: &n, diags: diags}
}

// keptKeys is the allow-list rule that keeps the given top-level keys whole.
func keptKeys(keys []string) *allowRule {
	keep := &allowRule{keep: true}
	members := make(map[string]*allowRule, len(keys))
	for _, k := range keys {
		members[k] = keep
	}
	return &allowRule{members: members}
}

// tomlValue converts a TOML value. Integers that fit int64 are integers;
// floats and date-times keep their literal as a string, since the model has
// no such kinds. keyName is the key that holds v, for secrets.Detect.
func tomlValue(v *TOMLValue, keyName string) model.Value {
	l := model.Loc{Line: v.Span.Start.Line, Col: v.Span.Start.Column}
	switch v.Kind {
	case TOMLTable:
		members := make([]model.Member, len(v.Members))
		for i, m := range v.Members {
			members[i] = model.Member{Key: m.Name, Value: tomlValue(m.Value, m.Name)}
		}
		return model.NewMap(members, l)
	case TOMLArray:
		items := make([]model.Value, len(v.Elems))
		for i, e := range v.Elems {
			items[i] = tomlValue(e, keyName)
		}
		return model.NewList(items, l)
	case TOMLBool:
		return model.NewBool(v.Text == "true", l)
	case TOMLInteger:
		if i, err := strconv.ParseInt(strings.ReplaceAll(v.Text, "_", ""), 0, 64); err == nil {
			return model.NewInt(i, l)
		}
	case TOMLString, TOMLFloat, TOMLDateTime:
	}
	return model.NewString(v.Text, keyName, l)
}
