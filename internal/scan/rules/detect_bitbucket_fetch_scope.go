// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import "strings"

// fetchScopeDetail identifies scopes whose effects the fetch walker cannot
// establish. Function bodies are definitions, not immediately executed code;
// here-documents may be data or programs; assignments inside substitutions
// need a separate variable environment. Leave these unassessed rather than
// carrying the surrounding shell's variables through them. The depth limit
// also bounds nested substitutions in adversarial input.
func fetchScopeDetail(text string, depth int, substitution bool) string {
	if depth >= maxShellDepth {
		return detailFetchScope
	}
	command, _, _ := ungroup(text)
	command = afterKeywords(command)
	words := shellWords(command)
	if len(words) == 0 || strings.HasPrefix(words[0], "#") {
		return ""
	}
	name, tail, paren := strings.Cut(command, "(")
	function := paren && isAssign(strings.TrimSpace(name)+"=") && strings.HasPrefix(strings.TrimSpace(tail), ")")
	if words[0] == "function" || function {
		return detailFetchArgs
	}
	if substitution && len(assignedNames(words)) > 0 {
		return detailFetchScope
	}
	plain, inner := blankQuoted(text)
	if strings.Contains(plain, "<<") {
		return detailFetchScope
	}
	// Double-quoted substitutions were collected by blankQuoted; collect
	// the unquoted forms without mistaking quoted parentheses for closers.
	for k := 0; k < len(plain); k++ {
		switch {
		case plain[k] == '\\':
			k++
		case strings.HasPrefix(plain[k:], "$("):
			end := substitutionEnd(plain, k)
			inner = append(inner, strings.TrimSuffix(plain[k+2:end], ")"))
			k = end - 1
		case plain[k] == '`':
			end := k + 1
			for end < len(plain) && plain[end] != '`' {
				if plain[end] == '\\' && end+1 < len(plain) {
					end++
				}
				end++
			}
			inner = append(inner, plain[k+1:end])
			k = end
		}
	}
	for _, body := range inner {
		for _, command := range shellCommands(body) {
			if detail := fetchScopeDetail(command.text, depth+1, true); detail != "" {
				return detail
			}
		}
	}
	return ""
}
