// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
	scanrules "github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/classify"
)

// workflowRunPatterns analyses the static shell around direct secret references.
// They become opaque shell variables for analysis only: the original run value,
// expression names and locations stay intact. Expressions that compute arbitrary
// shell text, secret-derived programs and malformed input remain Unknown.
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
	expressions := 0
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
		if err != nil || len(tokens) != 3 || tokens[0].Kind != GHATokIdent ||
			!strings.EqualFold(tokens[0].Text, "secrets") || !isOp(tokens, 1, ".") || tokens[2].Kind != GHATokIdent {
			return unknown
		}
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
			if strings.Contains(segment.Program, marker) {
				return unknown
			}
		}
	}
	return (&scanrules.Patterns{}).Value(model.NewString(text, "", run.Loc()))
}
