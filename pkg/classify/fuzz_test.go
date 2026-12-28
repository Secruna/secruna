// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// classifyInvariants returns what is wrong with res, the result of Classify on
// an input of n bytes, and again, the result of the second call on the same
// input (guard-classification §6.6, §6.9, NFR-0.2):
//
//   - the class is one of the five; with a parse error or no segment it is
//     unknown, and with an input over MaxInputBytes never read or local;
//   - a parse error is unknown + indirection with no segment;
//   - no segment is deeper than MaxDepth, none is above the command's class,
//     and there are at most MaxSegments of them;
//   - tags and programs are sorted and unique;
//   - the second call gives the same result.
func classifyInvariants(n int, res, again Classification) error {
	low := res.Class == ClassRead || res.Class == ClassLocal
	switch {
	case rank(res.Class) < 0:
		return fmt.Errorf("class %q is not a class", res.Class)
	case (res.ParseError != "" || len(res.Segments) == 0) && res.Class != ClassUnknown, low && n > MaxInputBytes:
		return fmt.Errorf("class %s with parse error %q, %d segments, %d bytes", res.Class, res.ParseError, len(res.Segments), n)
	case res.ParseError != "" && (res.Class != ClassUnknown || !slices.Equal(res.Tags, []string{TagIndirection}) || len(res.Segments) > 0):
		return fmt.Errorf("parse error %q with class %s, tags %q, %d segments", res.ParseError, res.Class, res.Tags, len(res.Segments))
	case len(res.Segments) > MaxSegments:
		return fmt.Errorf("%d segments", len(res.Segments))
	case !slices.IsSorted(res.Tags) || len(slices.Compact(slices.Clone(res.Tags))) != len(res.Tags):
		return fmt.Errorf("tags %q are not sorted and unique", res.Tags)
	case !slices.IsSorted(res.Programs) || len(slices.Compact(slices.Clone(res.Programs))) != len(res.Programs):
		return fmt.Errorf("programs %q are not sorted and unique", res.Programs)
	case !reflect.DeepEqual(res, again):
		return errors.New("a second call gives another result")
	}
	for _, s := range res.Segments {
		if s.Depth > MaxDepth || rank(s.Class) < 0 || rank(s.Class) > rank(res.Class) {
			return fmt.Errorf("segment %q: depth %d, class %q under command class %s", s.Program, s.Depth, s.Class, res.Class)
		}
	}
	return nil
}

// FuzzClassify checks that Classify never panics and that its result keeps
// the invariants of classifyInvariants (guard-classification §10, NFR-0.2).
// The workflow fuzz-nightly.yml runs it. The first seeds and the
// scope SB are those of the earlier FuzzClassify of precedence_test.go, which
// this one replaces. NetworkCommand reads the same input: no panic, no result
// next to an error, and only hosts that networkProblem accepts.
func FuzzClassify(f *testing.F) {
	for _, s := range []string{
		"cd src && cat main.go", "(cd /etc; ls) | tee out.txt &", "echo a &>out.txt", "pushd a; popd; popd",
		"{ cd a; } > f; f() { cd b; }; f", "curl -XPOST https://example.com/a", "sort -o", "cat $(ls) <(ls) `ls`",
		"if cd a; then ls; fi > /dev/null", "[[ -f a ]] > b", "sh -c 'cd a && ls' | xargs rm", "az devops invoke --out-file",
		"bash <<'EOF'\ngit push\nEOF", "sh <<< 'echo $(ls)'", `cmd /c "dir & del x"`, "echo $(git push) $(ls); (ls)",
		"git push origin main", "ls & git push", `c'u'rl -X POST https://example.com -d a=b`, "env -i nohup sudo git push",
		"sh -c 'eval \"git push\"'", `echo "$(git push)"`, "cat <(npm publish) | head -n 1", "( git push ) >/dev/null 2>&1 &",
		"git push # x", "cd /etc && touch x", "f() { git push; }; f", "echo x | base64 -d | sh", `find . -name -exec -ok git push {} + -exec sh -c 'ls' \;`, "bash <<'EOF'\ngit push\nEOF",
		"dig @192.0.2.53 example.com", "ping -qc 1 example.com", "socat - TCP:[::1]:80,fork", "gh api graphql -f query=@f",
		"curl -sd @f https://api.linear.app/graphql", "rsync -e ssh a b::c", "scp -P 1 a [::1]:b", "docker push a.b:1/c",
		"", "# only a comment", strings.Repeat("a;", MaxSegments+1), fill("$(", 2000), fill("a|", 2000),
	} {
		f.Add(s)
	}
	tab, err := Builtin()
	if err != nil {
		f.Fatal(err)
	}
	sc := testScopes()["SB"]
	f.Fuzz(func(t *testing.T, in string) {
		if err := classifyInvariants(len(in), Classify(in, sc, tab), Classify(in, sc, tab)); err != nil {
			t.Fatalf("Classify(%q): %v", in, err)
		}
		ms, err := tab.NetworkCommand(in, GitInfo{})
		if err != nil && ms != nil {
			t.Fatalf("NetworkCommand(%q): error %v with %d segments", in, err, len(ms))
		}
		if err := networkProblem(ms); err != nil {
			t.Fatalf("NetworkCommand(%q): %v", in, err)
		}
	})
}

// TestFuzzInvariantsCatchBrokenResult is the negative control of
// FuzzClassify: each broken result must break an invariant.
func TestFuzzInvariantsCatchBrokenResult(t *testing.T) {
	t.Parallel()
	ok := Classification{
		Class: ClassPublish, Tags: []string{TagNetwork}, Programs: []string{"git"},
		Segments: []SegmentResult{{Program: "git", Class: ClassPublish}},
	}
	if err := classifyInvariants(10, ok, ok); err != nil {
		t.Fatalf("a valid result breaks an invariant: %v", err)
	}
	for name, broken := range map[string]func(c *Classification){
		"no class":              func(c *Classification) { c.Class = "" },
		"parse error and read":  func(c *Classification) { c.ParseError, c.Class, c.Segments = "syntax", ClassRead, nil },
		"no segment and local":  func(c *Classification) { c.Class, c.Segments = ClassLocal, nil },
		"segment above command": func(c *Classification) { c.Class = ClassUnknown },
		"segment too deep":      func(c *Classification) { c.Segments = []SegmentResult{{Class: ClassPublish, Depth: MaxDepth + 1}} },
		"tags not sorted":       func(c *Classification) { c.Tags = []string{TagNetwork, TagIndirection} },
		"parse error with segment": func(c *Classification) {
			c.ParseError, c.Class, c.Tags = "syntax", ClassUnknown, []string{TagIndirection}
		},
	} {
		res := ok
		res.Segments = slices.Clone(ok.Segments)
		broken(&res)
		if classifyInvariants(10, res, res) == nil {
			t.Errorf("%s: no invariant broken", name)
		}
	}
	if classifyInvariants(10, ok, Classification{Class: ClassPublish}) == nil {
		t.Error("two different results: no invariant broken")
	}
}
