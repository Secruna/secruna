// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"path"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/hostclass"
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

// text joins up to 8 random fragments that are significant to the URL, host,
// path and glob parsers.
func (g gen) text() string {
	var b strings.Builder
	for range g.r.IntN(9) {
		b.WriteString(g.pick(
			"/", "/", `\`, ".", "..", ":", "//", "@", "[", "]", "%", "$", "~", "*", "**", "?", "!", "^", "-", "{", "}", " ",
			"a", "B", "0", "127", "::1", "http://", "localhost", "example.com", ".local", "C:", "$HOME", "${HOME}", "%USERPROFILE%",
			"home", "root", "etc", "Users", "Windows", ".ssh", ".AWS", "ä", "\x00", "\xff",
		))
	}
	return b.String()
}

// TestOperatorsPropertyHostClass: every text is in exactly one of the
// classes that host_class accepts, and ASCII case does not change it.
func TestOperatorsPropertyHostClass(t *testing.T) {
	t.Parallel()
	g := gen{rand.New(rand.NewPCG(53, 2026))} //nolint:gosec // G404: deterministic test input, not a secret
	classes := []string{hostLoopback, hostPrivate, hostSingleLabel, hostPublic, hostUnparsed}
	for range 20000 {
		s := g.text()
		class := hostclass.Classify(s)
		if !slices.Contains(classes, class) {
			t.Fatalf("Classify(%q) = %q, not a class of host_class", s, class)
		}
		if lower := hostclass.Classify(asciiLower(s)); lower != class {
			t.Fatalf("Classify(%q) = %q, in lower case %q", s, class, lower)
		}
	}
}

// TestOperatorsPropertyPathClasses: a path that could not be read has no
// class, a path is never both inside and outside the unit, a side is claimed
// only when it is known, and the separator does not change the classes.
func TestOperatorsPropertyPathClasses(t *testing.T) {
	t.Parallel()
	g := gen{rand.New(rand.NewPCG(54, 2026))} //nolint:gosec // G404: deterministic test input, not a secret
	known := []string{pathInsideUnit, pathOutsideUnit, pathHome, pathRoot, pathCredentialsDir, pathSystem}
	for range 20000 {
		s := g.text()
		classes, sideKnown, parsed := pathClasses(s)
		inside, outside := slices.Contains(classes, pathInsideUnit), slices.Contains(classes, pathOutsideUnit)
		switch {
		case !parsed && (len(classes) > 0 || sideKnown):
			t.Fatalf("pathClasses(%q) = %v, side known %t, for a path that was not read", s, classes, sideKnown)
		case inside && outside, (inside || outside) && !sideKnown:
			t.Fatalf("pathClasses(%q) = %v, side known %t", s, classes, sideKnown)
		case slices.ContainsFunc(classes, func(c string) bool { return !slices.Contains(known, c) }):
			t.Fatalf("pathClasses(%q) = %v, not all classes of path_class", s, classes)
		}
		slashed, slashedSide, slashedParsed := pathClasses(strings.ReplaceAll(s, `\`, "/"))
		if !slices.Equal(classes, slashed) || sideKnown != slashedSide || parsed != slashedParsed {
			t.Fatalf("pathClasses(%q) = %v %t %t, with slashes %v %t %t", s, classes, sideKnown, parsed, slashed, slashedSide, slashedParsed)
		}
	}
}

// TestOperatorsPropertyGlob: a pattern that globPattern accepts matches what
// a direct recursive reading of doublestar matches, ** matches every name,
// and a name with its special characters escaped matches itself.
func TestOperatorsPropertyGlob(t *testing.T) {
	t.Parallel()
	g := gen{rand.New(rand.NewPCG(55, 2026))} //nolint:gosec // G404: deterministic test input, not a secret
	var reference func(ps, ns []string) bool
	reference = func(ps, ns []string) bool {
		switch {
		case len(ps) == 0:
			return len(ns) == 0
		case ps[0] == "**":
			return reference(ps[1:], ns) || len(ns) > 0 && reference(ps, ns[1:])
		case len(ns) == 0:
			return false
		}
		ok, err := path.Match(ps[0], ns[0])
		return err == nil && ok && reference(ps[1:], ns[1:])
	}
	escape := strings.NewReplacer("*", `\*`, "?", `\?`, "[", `\[`, "]", `\]`, "{", `\{`, "}", `\}`)
	matched := 0
	for range 20000 {
		name := strings.ReplaceAll(g.text(), `\`, "/")
		segs := strings.Split(name, "/")
		for i := range segs { // a pattern near the name, so that some match
			if g.r.IntN(2) == 0 {
				segs[i] = g.pick("**", "*", "?", "[!a]", "[a-z]", "a*", g.text())
			}
		}
		if p, ok := globPattern(strings.Join(segs, "/")); ok {
			got := globMatch(p, name)
			if want := reference(strings.Split(p, "/"), strings.Split(name, "/")); got != want {
				t.Fatalf("globMatch(%q, %q) = %t, want %t", p, name, got, want)
			}
			if got {
				matched++
			}
		}
		if !globMatch("**", name) {
			t.Fatalf("** does not match %q", name)
		}
		if p, ok := globPattern(escape.Replace(name)); !ok || !globMatch(p, name) {
			t.Fatalf("the escaped name %q does not match itself (accepted %t)", name, ok)
		}
	}
	if matched < 1000 {
		t.Errorf("only %d patterns matched: the generator does not test matches", matched)
	}
}

// TestMarkedWordProperty: markedWord finds a word exactly when the text
// contains the marker; the word holds the first marker, no blank, quote or
// semicolon, and ends at one or at an end of the text.
func TestMarkedWordProperty(t *testing.T) {
	const stops = " \t\n\"'`;"
	g := gen{rand.New(rand.NewPCG(56, 2026))} //nolint:gosec // G404: deterministic test input, not a secret
	found := 0
	for range 5000 {
		var b strings.Builder
		for range g.r.IntN(8) {
			b.WriteString(g.pick("refs/pull/", "refs/merge-requests/", "refs/", "7/head", "+", ":", "é", "\xff", " ", "\t", "\n", `"`, "'", "`", ";"))
		}
		text, marker := b.String(), g.pick("refs/pull/", "refs/merge-requests/", "")
		s, e := markedWord(text, marker)
		if marker == "" || !strings.Contains(text, marker) {
			if s != -1 || e != -1 {
				t.Fatalf("markedWord(%q, %q) = %d, %d; want none", text, marker, s, e)
			}
			continue
		}
		found++
		first := strings.Index(text, marker)
		if s < 0 || e > len(text) || s > first || e < first+len(marker) {
			t.Fatalf("markedWord(%q, %q) = %d, %d; the marker is at %d", text, marker, s, e, first)
		}
		if strings.ContainsAny(text[s:e], stops) || (s > 0 && !strings.Contains(stops, text[s-1:s])) || (e < len(text) && !strings.Contains(stops, text[e:e+1])) {
			t.Fatalf("markedWord(%q, %q) = %q; not a whole word", text, marker, text[s:e])
		}
	}
	if found == 0 {
		t.Error("no input contained its marker")
	}
}
