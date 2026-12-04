// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"context"
	"path"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
)

// KindEnvEntry is the node kind of one line of a tracked .env file
// (scan-engine §3.4).
const KindEnvEntry = "env_entry"

// ModelEnv builds one env_entry node per KEY=VALUE line of every tracked
// .env or .env.* file of a repository unit (scan-engine §3.4): key, value
// and line. The value passes through secrets.Detect with its key (§5.4 item
// 1), so a detected secret is a secret probe; the value of a line cut at the
// length limit is Unknown. An untracked file yields nothing. A file whose
// tracked state is Unknown, or that the lines parser refuses, yields no node
// and an Unparsed record naming env_entry. Unsupported non-comment lines
// yield parse diagnostics and one Unparsed record for the file; valid lines
// in that file still yield nodes.
func ModelEnv(ctx context.Context, u UnitInput) Produced {
	var out Produced
	for _, f := range u.Files {
		if base := path.Base(f.Path); base != ".env" && !strings.HasPrefix(base, ".env.") || !isRepoScope(f.Scope) {
			continue
		}
		tracked, known := gitTracked(u, f).Bool()
		if known && !tracked {
			continue
		}
		var doc *LineDoc
		if known {
			var diags []Diagnostic
			doc, diags = Lines(ctx, Input{Unit: u.ID, Path: f.Path, Data: f.Data})
			out.Diagnostics = append(out.Diagnostics, diags...)
		}
		if doc == nil {
			out.Unparsed = append(out.Unparsed, Unparsed{Unit: u.ID, Path: f.Path, Kinds: []string{KindEnvEntry}})
			continue
		}
		unparsed := false
		for _, line := range doc.Lines {
			if text := strings.TrimSpace(line.Text); text == "" || strings.HasPrefix(text, "#") {
				continue
			}
			key, value, ok := envPair(line.Text)
			if !ok {
				out.Diagnostics = append(out.Diagnostics, shapeDiagnostic(u, f, line.Number, 1, "invalid environment assignment"))
				unparsed = true
				continue
			}
			l := model.Loc{Line: line.Number}
			v := model.NewUnknown(reasonUnparsed, l)
			if !line.Truncated {
				v = model.NewString(value, key, l)
			}
			n := commonNode(u, f, KindEnvEntry)
			n.Fields = []model.Member{
				{Key: "key", Value: model.NewString(key, "", l)},
				{Key: "value", Value: v},
				{Key: "line", Value: model.NewInt(int64(line.Number), l)},
			}
			out.Nodes = append(out.Nodes, n)
		}
		if unparsed {
			out.Unparsed = append(out.Unparsed, Unparsed{Unit: u.ID, Path: f.Path, Kinds: []string{KindEnvEntry}})
		}
	}
	return out
}

// envPair splits one line into KEY and VALUE. It drops a leading export
// followed by a space or tab, spaces around the key and value, and one pair
// of matching quotes around the value. Comments and lines whose key is not
// a variable name are not pairs.
func envPair(text string) (key, value string, ok bool) {
	text = strings.TrimSpace(text)
	if rest, exported := strings.CutPrefix(text, "export"); exported && len(rest) > 0 && (rest[0] == ' ' || rest[0] == '\t') {
		text = rest
	}
	key, value, ok = strings.Cut(text, "=")
	key, value = strings.TrimSpace(key), strings.TrimSpace(value)
	if !ok || !envName(key) {
		return "", "", false
	}
	if n := len(value); n >= 2 && value[0] == value[n-1] && (value[0] == '"' || value[0] == '\'') {
		value = value[1 : n-1]
	}
	return key, value, true
}

// envName reports whether s is a variable name: a letter or "_", then
// letters, digits, "_", "." or "-".
func envName(s string) bool {
	for i, r := range s {
		switch {
		case r == '_', r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z':
		case i > 0 && (r >= '0' && r <= '9' || r == '.' || r == '-'):
		default:
			return false
		}
	}
	return s != ""
}
