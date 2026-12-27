// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ruletest

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/secrets"
)

// githubPatSHA256 is the SHA-256 of the expansion of {{secret:github_pat:1}}
// in the case SCN-501.tests/tp-3-codex-http-headers. The value itself is not
// written here, so that no source file holds a secret-shaped literal; its
// digest pins it across runs and machines (criterion 4).
const githubPatSHA256 = "e27930045bb3aaae517e54859470aafa00148c40eda9ca410c3ddd72688e0528"

// TestTemplatesCoverEveryDetectPattern: every pattern of pkg/secrets that
// yields findings has a template, so a fixture can exercise each of them.
func TestTemplatesCoverEveryDetectPattern(t *testing.T) {
	t.Parallel()
	tpls := Templates()
	for _, p := range secrets.Patterns() {
		if p.Profile == secrets.ProfileRedact {
			continue
		}
		if !slices.ContainsFunc(tpls, func(tp Template) bool { return tp.Pattern == p.ID }) {
			t.Errorf("no template for pattern %s", p.ID)
		}
	}
	if !slices.IsSortedFunc(tpls, func(a, b Template) int { return strings.Compare(a.Name, b.Name) }) {
		t.Error("Templates() is not in name order")
	}
}

// TestSyntheticMatchesItsPattern: for every template, several seeds and
// several n, pkg/secrets detects the value in its context as exactly the
// template's pattern, over the whole value.
func TestSyntheticMatchesItsPattern(t *testing.T) {
	t.Parallel()
	seeds := []string{"SCN-501.tests/tp-1-env-literal", "SCN-999.tests/tn-2-other", "x"}
	for _, tp := range Templates() {
		for _, seed := range seeds {
			for n := 1; n <= 3; n++ {
				v, err := Synthetic(tp.Name, seed, n)
				if err != nil {
					t.Fatalf("Synthetic(%s, %s, %d): %v", tp.Name, seed, n, err)
				}
				text := tp.Before + v + tp.After
				ms := secrets.Detect(text, tp.Key)
				covered := slices.ContainsFunc(ms, func(m secrets.Match) bool {
					return m.Pattern == tp.Pattern && m.Start <= len(tp.Before) && m.End >= len(tp.Before)+len(v)
				})
				if len(ms) != 1 || !covered {
					t.Errorf("%s seed %s n %d: Detect = %+v, want one %s match over the value", tp.Name, seed, n, ms, tp.Pattern)
				}
			}
		}
	}
}

// TestSyntheticIsDeterministic: the value depends on name, seed and n only,
// and each of them changes it.
func TestSyntheticIsDeterministic(t *testing.T) {
	t.Parallel()
	for _, tp := range Templates() {
		a, errA := Synthetic(tp.Name, "SCN-501.tests/tp-1", 1)
		b, errB := Synthetic(tp.Name, "SCN-501.tests/tp-1", 1)
		c, errC := Synthetic(tp.Name, "SCN-501.tests/tp-1", 2)
		d, errD := Synthetic(tp.Name, "SCN-501.tests/tp-2", 1)
		if err := firstErr(errA, errB, errC, errD); err != nil {
			t.Fatalf("%s: %v", tp.Name, err)
		}
		if a != b || a == c || a == d {
			t.Errorf("%s: not deterministic per (seed, n): same=%t, n changes=%t, seed changes=%t", tp.Name, a == b, a != c, a != d)
		}
	}
}

// TestGithubPatExpansionIsPinned is criterion 4: {{secret:github_pat:1}}
// expands to the same value on every run and machine, and the value matches
// the github_pat form of the pkg/secrets pattern github_token.
func TestGithubPatExpansionIsPinned(t *testing.T) {
	t.Parallel()
	out, values, err := Expand([]byte(`token = "{{secret:github_pat:1}}"`), "SCN-501.tests/tp-3-codex-http-headers")
	if err != nil || len(values) != 1 {
		t.Fatalf("Expand: %d values, %v", len(values), err)
	}
	v := values[0]
	sum := sha256.Sum256([]byte(v))
	if got := hex.EncodeToString(sum[:]); got != githubPatSHA256 {
		t.Errorf("sha256 of the expansion = %s, want %s", got, githubPatSHA256)
	}
	if string(out) != `token = "`+v+`"` {
		t.Error("expansion is not substituted in place")
	}
	if !strings.HasPrefix(v, "github_pat_") {
		t.Error("expansion lacks the github_pat_ prefix")
	}
	ms := secrets.Detect(v, "")
	if len(ms) != 1 || ms[0].Pattern != "github_token" || ms[0].Start != 0 || ms[0].End != len(v) {
		t.Errorf("Detect = %+v, want one github_token match over the value", ms)
	}
}

// TestExpand: values in order of first use without repeats, no template
// left; unknown names, n below 1 and malformed templates are errors that do
// not echo the input.
func TestExpand(t *testing.T) {
	t.Parallel()
	in := `a={{secret:npm_token:1}} b={{secret:github_pat:1}} c={{secret:npm_token:1}} d={{secret:npm_token:2}}`
	out, values, err := Expand([]byte(in), "s")
	if err != nil {
		t.Fatal(err)
	}
	want := make([]string, 0, 3)
	for _, x := range []struct {
		name string
		n    int
	}{{"npm_token", 1}, {"github_pat", 1}, {"npm_token", 2}} {
		v, err := Synthetic(x.name, "s", x.n)
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, v)
	}
	if !slices.Equal(want, values) {
		t.Errorf("values differ: got %d, want %d in order of first use", len(values), len(want))
	}
	if exp := "a=" + want[0] + " b=" + want[1] + " c=" + want[0] + " d=" + want[2]; string(out) != exp {
		t.Errorf("Expand output differs from the substituted input")
	}
	plain, values, err := Expand([]byte("no template {{other}}"), "s")
	if err != nil || len(values) != 0 || string(plain) != "no template {{other}}" {
		t.Errorf("text without templates changed: %q %d %v", plain, len(values), err)
	}
	for _, bad := range []string{
		"{{secret:no_such_pattern:1}}", "{{secret:npm_token:0}}", "{{secret:npm_token}}",
		"{{secret:npm_token:1", "{{secret:npm_token:x}}", "{{secret:npm_token:99999999999999999999}}",
	} {
		_, _, err := Expand([]byte("k="+bad), "s")
		if err == nil {
			t.Errorf("Expand(%q) = nil error", bad)
			continue
		}
		if strings.Contains(err.Error(), bad) {
			t.Errorf("error of %q echoes the input: %v", bad, err)
		}
	}
}

// TestCheckDetected: a value that pkg/secrets does not detect as the pattern
// of its template is refused, because a true_negative case with it would pass
// for the wrong reason. The error does not carry the value.
func TestCheckDetected(t *testing.T) {
	t.Parallel()
	i := slices.IndexFunc(Templates(), func(tp Template) bool { return tp.Name == "password_pair" })
	if i < 0 {
		t.Fatal("no template password_pair")
	}
	tp := Templates()[i]
	good, err := Synthetic(tp.Name, "s", 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkDetected(tp, good); err != nil {
		t.Errorf("checkDetected of a synthetic value = %v, want nil", err)
	}
	// your_ and one-case words are a placeholder to pkg/secrets; the other is
	// another pattern.
	other, err := Synthetic("github_token", "s", 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"your_" + strings.ToLower(good[5:]), other, ""} {
		err := checkDetected(tp, v)
		if err == nil {
			t.Errorf("checkDetected accepted a value of %d characters that is no %s", len(v), tp.Pattern)
		} else if v != "" && strings.Contains(err.Error(), v) {
			t.Error("the error echoes the value")
		}
	}
}

func firstErr(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}
