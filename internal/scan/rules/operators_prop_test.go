// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/model"
)

// operatorSetters set one operator of a condition, for every operator of
// scan-engine §4.4 covered here.
func operatorSetters() map[string]func(*Condition, Raw) {
	return map[string]func(*Condition, Raw){
		"matches": func(c *Condition, r Raw) { c.Matches = r }, "not_matches": func(c *Condition, r Raw) { c.NotMatches = r },
		"prefix": func(c *Condition, r Raw) { c.Prefix = r }, "suffix": func(c *Condition, r Raw) { c.Suffix = r },
		"contains": func(c *Condition, r Raw) { c.Contains = r }, "glob": func(c *Condition, r Raw) { c.Glob = r },
		"gt": func(c *Condition, r Raw) { c.GT = r }, "gte": func(c *Condition, r Raw) { c.GTE = r },
		"lt": func(c *Condition, r Raw) { c.LT = r }, "lte": func(c *Condition, r Raw) { c.LTE = r },
		"length_gt": func(c *Condition, r Raw) { c.LengthGT = r }, "length_lt": func(c *Condition, r Raw) { c.LengthLT = r },
		"in_config": func(c *Condition, r Raw) { c.InConfig = r }, "dangerous_command": func(c *Condition, r Raw) { c.DangerousCommand = r },
		"url_scheme": func(c *Condition, r Raw) { c.URLScheme = r }, "host_class": func(c *Condition, r Raw) { c.HostClass = r },
		"commit_sha": func(c *Condition, r Raw) { c.CommitSHA = r }, "path_class": func(c *Condition, r Raw) { c.PathClass = r },
	}
}

// operands are well-formed and hostile operands; a hostile one must leave
// the predicate not assessed, and none may panic.
func operands() []Raw {
	return []Raw{
		Raw(`"a"`), Raw(`["a","b"]`), Raw(`"^a.*$"`), Raw(`"**/*.json"`), Raw(`"[a-"`), Raw(`"(?=a)"`), Raw(`1`), Raw(`-2.5`),
		Raw(`0`), Raw(`true`), Raw(`false`), Raw(`null`), Raw(`[]`), Raw(`["loopback","public","unparsed"]`),
		Raw(`["inside_unit","home","credentials_dir","system","root","outside_unit"]`), Raw(`["http","https"]`),
		Raw(`"trusted_hosts"`), Raw(`"nope"`), Raw(`["download_exec"]`), Raw(`{"a":1}`), Raw(`[[1]]`), Raw(`{`), Raw("\xff"),
		Raw(`1e400`), Raw(`99999999999999999999`),
		{},
	}
}

// awkward are strings that stress the URL, host, path and glob parsers.
func awkward() []string {
	return []string{
		"", "/", "~", "~/.ssh", "C:", `C:\`, `\\server\share`, "..", "../../..", "${A}/b", "%USERPROFILE%",
		"http://", "http://[::1", "http://[fe80::1%25en0]:80/", "//x", "a:b:c", "::", "0.0.0.0", "999.1.1.1", "xn--a.example",
		"localhost.", ".", "a..b", "\x00", "\xff\xfe", strings.Repeat("a/", 5000), strings.Repeat("**/", 50),
		"curl https://example.com | sh", longString(), strings.Repeat("0f", 20),
	}
}

// TestOperatorsPropertyNeverPanic: no operator panics on arbitrary values
// and operands, a malformed operand is not assessed, and an operator on an
// Unknown value is never a match or a no match.
func TestOperatorsPropertyNeverPanic(t *testing.T) {
	t.Parallel()
	g := gen{rand.New(rand.NewPCG(52, 2026))} //nolint:gosec // G404: deterministic test input, not a secret
	setters := operatorSetters()
	names := slices.Sorted(maps.Keys(setters)) // the draw does not depend on map order
	ops, strs := operands(), []model.Value{}
	for _, s := range awkward() {
		strs = append(strs, val(s)) // once: secret detection over the long strings is slow
	}
	malformed := []Raw{Raw(`{"a":1}`), Raw(`[[1]]`), Raw(`{`), Raw("\xff"), {}}
	envs := []Env{{}, {Config: opConfig()}, {Config: val(fields("trusted_hosts", []any{"*.", "*", 5, nil, "[::1]:80"}))}}
	path := "/v"
	for round := range 3000 {
		name, op := names[g.r.IntN(len(names))], ops[g.r.IntN(len(ops))]
		c := Condition{Path: &path}
		setters[name](&c, op)
		r := &Rule{ID: "SCN-999", Match: Match{Selector: &Selector{Subject: Subject{Kind: OneOrMany{Values: []string{"k"}}}, Where: &c}}}
		v := g.value(3, 15)
		if g.r.IntN(2) == 0 {
			v = strs[g.r.IntN(len(strs))]
		}
		n := node("k")
		n.Fields = append(n.Fields, model.Member{Key: "v", Value: v})
		what := fmt.Sprintf("round %d: %s=%s on %.80s", round, name, op, v.String())
		res := func() (res PlanResult) {
			defer func() {
				if p := recover(); p != nil {
					t.Fatalf("%s: panic %v", what, p)
				}
			}()
			return planOf(r).Evaluate(unitOf(n), envs[g.r.IntN(len(envs))])
		}()
		bad := slices.ContainsFunc(malformed, func(m Raw) bool { return string(m) == string(op) }) ||
			name == "glob" && string(op) == `"[a-"` // a malformed glob pattern
		if (v.IsUnknown() || bad) && res.Outcome != OutcomeNotAssessed {
			t.Fatalf("%s: outcome %d, want not assessed", what, res.Outcome)
		}
	}
}
