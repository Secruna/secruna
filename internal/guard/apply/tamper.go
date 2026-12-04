// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package apply

import (
	"context"

	"github.com/secruna/secruna/internal/guard/selfprotect"
	"github.com/secruna/secruna/internal/scan/parse"
)

// TamperSettings is the settings parser of the tamper check (selfprotect.Options.Settings,
// guard-runtime §10.4 steps 1.4, 1.5 and 2), built on internal/scan/parse, which
// internal/guard/selfprotect cannot import because the hook imports it.
func TamperSettings() selfprotect.Settings {
	return selfprotect.Settings{JSON: tamperJSON, TOML: tamperTOML}
}

func tamperJSON(ctx context.Context, data []byte) (selfprotect.JSONDoc, bool) {
	ctx, cancel := parse.WithParseBudget(ctx)
	defer cancel()
	tree, diags := parse.JSONC(ctx, parse.Input{Data: data, Syntax: parse.SyntaxJSON})
	for _, d := range diags {
		if d.Code == parse.CodeDuplicateKey || d.Class == parse.ClassError {
			return nil, false
		}
	}
	if tree == nil || tree.Root == nil || tree.Root.Kind != parse.KindObject {
		return nil, false
	}
	text := func(n *parse.Node) []byte {
		if n.StartOffset < 0 || n.EndOffset > len(data) || n.StartOffset > n.EndOffset {
			return nil
		}
		return data[n.StartOffset:n.EndOffset]
	}
	return func(ptr string) (selfprotect.JSONNode, bool) {
		n := tree.Lookup(ptr)
		if n == nil {
			return selfprotect.JSONNode{}, false
		}
		out := selfprotect.JSONNode{Kind: "other", Text: text(n)}
		switch n.Kind {
		case parse.KindObject:
			out.Kind = "object"
		case parse.KindArray:
			out.Kind = "array"
			for _, e := range n.Elements {
				out.Elements = append(out.Elements, text(e))
			}
		case parse.KindBool:
			out.Kind, out.Bool = "bool", n.Bool
		case parse.KindString, parse.KindNumber, parse.KindNull:
			// Kept as "other"; the tamper check only reads objects, arrays and booleans.
		}
		return out, true
	}, true
}

func tamperTOML(ctx context.Context, data []byte) (hooksOff, ok bool) {
	ctx, cancel := parse.WithParseBudget(ctx)
	defer cancel()
	doc, _ := parse.TOML(ctx, parse.Input{Data: data, Syntax: parse.SyntaxTOML})
	if doc == nil {
		return false, false
	}
	v, found := doc.Lookup("/features/hooks")
	return found && v.Kind == parse.TOMLBool && v.Text == "false", true
}
