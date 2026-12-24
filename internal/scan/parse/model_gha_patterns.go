// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
	scanrules "github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/classify"
)

// workflowRunPatterns analyses the static shell around the expressions of a
// run script. They become opaque shell variables for analysis only: the
// original run value, expression names and locations stay intact. A pattern of
// the static text is reported in any case. Without one, a script is known to
// have none only when its expressions are secret references and none of them
// is a program; other expressions may hold any shell text and leave it
// Unknown, as does malformed input.
func workflowRunPatterns(run model.Value) model.Value {
	if run.Kind() == model.KindNull {
		return run
	}
	unknown := model.NewUnknown(reasonUnparsed, run.Loc())
	s, ok := run.Str()
	if _, probe := run.Secret(); !ok || probe || len(s) > classify.MaxInputBytes {
		return unknown
	}
	const marker = "SECRUNA_GHA_SECRET"
	var normalized strings.Builder
	expressions, dynamic := 0, false
	for {
		start := strings.Index(s, "${{")
		if start < 0 {
			normalized.WriteString(s)
			break
		}
		expressions++
		if expressions > MaxGHAExprsPerField {
			return unknown
		}
		tokens, end, err := lexGHA(s, start+3, true)
		if err != nil {
			return unknown
		}
		dynamic = dynamic || !secretReference(tokens)
		normalized.WriteString(s[:start])
		normalized.WriteString("${" + marker + "}")
		s = s[end:]
	}
	text := normalized.String()
	if expressions > 0 {
		parsed, err := classify.Parse(text)
		if err != nil {
			return unknown
		}
		for _, segment := range parsed.Segments {
			dynamic = dynamic || strings.Contains(segment.Program, marker)
		}
	}
	patterns := (&scanrules.Patterns{}).Value(model.NewString(text, "", run.Loc()))
	if dynamic && patterns.Len() == 0 {
		return unknown
	}
	return patterns
}

// secretReference reports whether an expression is nothing but one secret:
// secrets.NAME, secrets['NAME'] or the job token github.token. A computed
// index, a function and every other context may hold any shell text.
func secretReference(tokens []GHAToken) bool {
	property := ""
	switch {
	case len(tokens) == 3 && isOp(tokens, 1, ".") && tokens[2].Kind == GHATokIdent,
		len(tokens) == 4 && isOp(tokens, 1, "[") && tokens[2].Kind == GHATokString && isOp(tokens, 3, "]"):
		property = tokens[2].Text
	}
	if property == "" || tokens[0].Kind != GHATokIdent {
		return false
	}
	return strings.EqualFold(tokens[0].Text, "secrets") ||
		strings.EqualFold(tokens[0].Text, "github") && strings.EqualFold(property, "token")
}
