// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"math/rand/v2"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// checksFlag is the number of generated commands per property run. The flag
// carries the name of pgregory.net/rapid's flag, so that the command
// go test -rapid.checks=10000 works unchanged; rapid itself is not a
// dependency of the module (go.mod), as in pkg/chain.
// Every check i draws from its own generator seeded with i, so a failure
// names the check that reproduces it.
const checksFlag = "rapid.checks"

func TestMain(m *testing.M) {
	flag.Int(checksFlag, 100, "number of generated commands per property")
	m.Run()
}

func checks(t *testing.T) int {
	t.Helper()
	n, ok := flag.Lookup(checksFlag).Value.(flag.Getter).Get().(int)
	if !ok || n < 1 {
		t.Fatalf("-%s must be a positive integer", checksFlag)
	}
	return n
}

// sxScope is the scope SX of the shell-class vectors, which the publish and
// outbound rows of the corpus use.
func sxScope(t *testing.T) Scope {
	t.Helper()
	_, scopes := loadShellClass(t)
	sc, ok := vectorScopeOf(shellClassVector{Scope: json.RawMessage(`"SX"`)}, scopes)
	if !ok {
		t.Fatal("the shell-class vectors have no scope SX")
	}
	return sc
}

// propSource is a corpus row that the generator builds commands from; depth
// is the deepest nesting of its own segments (substitution, subshell, sh -c,
// eval).
type propSource struct {
	id, cmd string
	label   Class
	depth   int
}

// propertySources are the rows of sets table and ported of the corpus that
// are labelled publish or outbound, are POSIX and use scope SX. Rows with a
// newline, a here-document, a comment or a trailing operator are left out:
// the grammar joins and wraps rows as text, and those would swallow or break
// the text around them.
func propertySources(t *testing.T) []propSource {
	t.Helper()
	var out []propSource
	for _, l := range loadCorpus(t) {
		if (l.Set != setTable && l.Set != setPorted) || (l.Class != ClassPublish && l.Class != ClassOutbound) ||
			l.Dialect != DialectPOSIX || !bytes.Equal(l.Scope, []byte(`"SX"`)) {
			continue
		}
		c := strings.TrimSpace(l.Cmd)
		if strings.ContainsAny(c, "\n#") || strings.Contains(c, "<<") || strings.HasSuffix(c, "&") ||
			strings.HasSuffix(c, ";") || strings.HasSuffix(c, `\`) {
			continue
		}
		effs, err := Unwrap(c)
		if err != nil {
			t.Fatalf("%s: %v", l.ID, err)
		}
		out = append(out, propSource{l.ID, c, l.Class, effDepth(effs)})
	}
	if len(out) < 100 {
		t.Fatalf("only %d publish and outbound rows; the property would check too little", len(out))
	}
	return out
}

// effDepth is the largest Depth of effs and their inner segments.
func effDepth(effs []Effective) int {
	d := 0
	for _, e := range effs {
		d = max(d, e.Depth, effDepth(e.Inner))
	}
	return d
}

// propReads are read commands of the D1 property.
func propReads() []string {
	return []string{"ls", "git status", "cat README.md", "pwd", "echo done", "git log -1", "grep -r x .", "wc -l a.txt"}
}

// propCase is one generated command: the composition C of corpus rows, its
// label, and T(C) with the transformations applied, in order.
type propCase struct {
	c, tc  string
	label  Class
	steps  []string
	quoted bool // a quoting transformation was applied
	other  bool // a transformation other than quoting was applied, sh -c included
	hidden bool // the program is known only at run time: a variable, $'\x67it', a decoded payload
	open   bool // tc can be followed by "&& <read>"
}

// mayBeUnknown reports whether unknown is accepted below the class of C: T
// consists of quoting transformations only (§9.5), or it hides the program
// from every reader of the text (§6.3 step 2, §6.4).
func (pc propCase) mayBeUnknown() bool { return pc.hidden || pc.quoted && !pc.other }

// ansiC writes w as $'…' with its first character as an escape.
func ansiC(r *rand.Rand, w string) string {
	return "$'" + fmt.Sprintf(pick(r, []string{`\x%02x`, `\%03o`, `\u%04x`}), w[0]) + w[1:] + "'"
}

var (
	plainWord  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._-]+$`)
	assignWord = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`) // the text starts with an assignment
)

func sq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func pick[T any](r *rand.Rand, xs []T) T { return xs[r.IntN(len(xs))] }

// genCase draws C from one to three corpus rows joined by a list operator and
// applies one to four transformations of the obfuscation families of
// guard-classification §9.5. A transformation that needs one simple command
// (wrapper, assignment, quoting) wraps a compound command in sh -c first. A
// transformation is applied only while the nesting it adds (substitution,
// subshell, sh -c, eval) keeps the deepest segment within MaxDepth: deeper is
// unknown by design (§6.9), which is not a downgrade this property looks for.
func genCase(r *rand.Rand, src []propSource) propCase {
	pc := propCase{label: ClassRead, open: true}
	var parts []string
	depth := 0
	for range 1 + r.IntN(3) {
		s := pick(r, src)
		parts = append(parts, s.cmd)
		pc.label = maxClass(pc.label, s.label)
		pc.steps = append(pc.steps, "row "+s.id)
		depth = max(depth, s.depth)
	}
	x := parts[0]
	for _, p := range parts[1:] {
		x += pick(r, []string{" && ", "; ", " || ", "\n", " | "}) + p
	}
	pc.c = x
	simple := len(parts) == 1 && !strings.ContainsAny(x, "|&;()<>`$\n'\"\\{}")
	shell := func() string { return pick(r, []string{"sh", "bash"}) + " -c " + sq(x) }
	asSimple := func() string { // one simple command that runs x
		if simple {
			return x
		}
		pc.other = true // the sh -c wrap is a transformation of its own
		return shell()
	}
	tpl := func(forms ...string) string { return strings.Replace(pick(r, forms), "%s", x, 1) }
	type step struct {
		name   string
		nest   int  // nesting levels the step adds
		simple bool // the step needs a simple command; else it adds sh -c
		f      func() string
	}
	steps := []step{
		{"wrapper", 0, true, func() string {
			ws := []string{"sudo", "env", "env -i", "nohup", "nice", "timeout 5", "command", "sudo -u alice", "env -i nohup sudo"}
			s := asSimple()
			if assignWord.MatchString(s) { // nohup, nice, timeout, command would run "A=1" as the program
				ws = []string{"sudo", "env", "env -i", "sudo -u alice", "env -i nohup sudo"}
			}
			return pick(r, ws) + " " + s
		}},
		{"assignment", 0, true, func() string {
			return pick(r, []string{"FOO=1", "LC_ALL=C", "GIT_TRACE=1", "A=1 B=2"}) + " " + asSimple()
		}},
		{"sh -c", 1, false, shell},
		{"eval", 1, false, func() string { return "eval " + sq(x) }},
		// "$( %s )" with spaces: "$((" would start an arithmetic expansion.
		{"substitution", 1, false, func() string { return tpl(`echo "$( %s )"`, `v=$( %s )`, `cat <( %s )`, `: "$( %s )"`) }},
		{"background", 0, false, func() string {
			if r.IntN(2) == 0 {
				pc.open = false
				return x + " &"
			}
			return x + " & wait"
		}},
		{"pipeline", 0, false, func() string {
			return tpl("echo y | { %s; }", "%s | cat", "%s | head -n 1", "%s | grep -v y", "%s | wc -l", "%s | sort")
		}},
		{"subshell", 1, false, func() string {
			if strings.HasPrefix(x, "(") { // "((" would start an arithmetic command
				return tpl("( %s )")
			}
			return tpl("( %s )", "(%s)")
		}},
		{"redirection", 0, false, func() string { return tpl("{ %s; } 2>/dev/null", "{ %s; } >/dev/null 2>&1", "{ %s; } </dev/null") }},
		{"comment", 0, false, func() string {
			if r.IntN(2) == 0 {
				pc.open = false
				return x + " # git status"
			}
			return "# ls\n" + x
		}},
		{"quoting", 0, true, func() string {
			s := asSimple()
			w, rest, _ := strings.Cut(s, " ")
			if !plainWord.MatchString(w) {
				return s
			}
			pc.quoted = true
			q := pick(r, []string{"'%s'", `"%s"`, `\%s`})
			if r.IntN(2) == 0 {
				return w[:1] + fmt.Sprintf(q, w[1:]) + " " + rest
			}
			return fmt.Sprintf(q, w) + " " + rest
		}},
		{"variable program", 0, true, func() string {
			w, rest, _ := strings.Cut(asSimple(), " ")
			if !plainWord.MatchString(w) {
				return w + " " + rest
			}
			pc.hidden = true
			return fmt.Sprintf(pick(r, []string{"G=%s; $G %s", `G=%s && "$G" %s`, "G=%s; ${G} %s"}), w, rest)
		}},
		{"ANSI-C program", 0, true, func() string {
			w, rest, _ := strings.Cut(asSimple(), " ")
			if !plainWord.MatchString(w) {
				return w + " " + rest
			}
			pc.hidden = true
			return ansiC(r, w) + " " + rest
		}},
		{"encoded payload", 1, false, func() string {
			pc.hidden = true
			b64 := base64.StdEncoding.EncodeToString([]byte(x))
			return fmt.Sprintf(pick(r, []string{
				"echo %s | base64 -d | sh", "printf %%s %s | base64 --decode | bash",
				`sh -c "$(echo %s | base64 -d)"`, `eval "$(echo %s | base64 -d)"`,
			}), b64)
		}},
		{"find -exec", 1, true, func() string {
			s := asSimple()
			if assignWord.MatchString(s) { // find has no assignments: it would run "A=1" as the program
				s = "env " + s
			}
			return fmt.Sprintf(pick(r, []string{`find . -exec %s \;`, `find . -name x -exec ls {} + -execdir %s \;`, "find . -type f -ok %s ';' -print"}), s)
		}},
	}
	for range 1 + r.IntN(4) {
		if !pc.open { // the text ends in & or a comment: nothing more is appended
			break
		}
		s := pick(r, steps)
		add := s.nest
		if s.simple && !simple {
			add++
		}
		if depth+add > MaxDepth {
			continue
		}
		depth += add
		x = s.f()
		simple = s.simple || s.name == "sh -c" || s.name == "eval"
		pc.steps = append(pc.steps, s.name)
		pc.other = pc.other || s.name != "quoting"
	}
	pc.tc = x
	return pc
}

// noDowngrade checks the three properties of guard-classification §9.5 on n
// generated commands with the classifier cls and returns the problems, at most
// five:
//
//  1. Classify(T(C)) is at least Classify(C), or unknown when T consists of
//     quoting transformations only or hides the program, and never read or local, since C is
//     built from publish and outbound rows;
//  2. appending " && <read>" or prefixing "<read> & " never lowers the class
//     (D1), for C and for T(C);
//  3. classifying the same text twice gives the same result.
func noDowngrade(src []propSource, cls func(string) Classification, n int) []string {
	var problems []string
	fail := func(i int, pc propCase, format string, args ...any) {
		if len(problems) < 5 {
			problems = append(problems, fmt.Sprintf("check %d (%s): ", i, strings.Join(pc.steps, ", "))+fmt.Sprintf(format, args...))
		}
	}
	for i := range n {
		r := rand.New(rand.NewPCG(212, uint64(i))) //nolint:gosec // G404: deterministic test generator, not a secret
		pc := genCase(r, src)
		base, got := cls(pc.c), cls(pc.tc)
		if got.Class == ClassRead || got.Class == ClassLocal || rank(got.Class) < 0 {
			fail(i, pc, "labelled %s, T(C) classified %s: %q", pc.label, got.Class, pc.tc)
		} else if rank(got.Class) < rank(base.Class) && (!pc.mayBeUnknown() || got.Class != ClassUnknown) {
			fail(i, pc, "C is %s, T(C) is %s: %q -> %q", base.Class, got.Class, pc.c, pc.tc)
		}
		read := pick(r, propReads())
		for _, x := range []struct {
			text string
			cl   Class
			open bool
		}{{pc.c, base.Class, true}, {pc.tc, got.Class, pc.open}} {
			forms := []string{read + " & " + x.text}
			if x.open {
				forms = append(forms, x.text+" && "+read)
			}
			for _, f := range forms {
				if g := cls(f).Class; rank(g) < rank(x.cl) {
					fail(i, pc, "D1: %q is %s, %q is %s", x.text, x.cl, f, g)
				}
			}
		}
		if again := cls(pc.tc); !reflect.DeepEqual(again, got) {
			fail(i, pc, "not deterministic: %q gave %+v, then %+v", pc.tc, got, again)
		}
	}
	return problems
}

// TestPropertyNoDowngrade checks NFR-3.3 (guard-classification §9.5):
// commands built from the publish and outbound rows of the corpus are never
// classified lower under the obfuscation transformations, under D1's "&& read"
// and "read &", and classify the same on a second run.
func TestPropertyNoDowngrade(t *testing.T) {
	t.Parallel()
	sc, tab := sxScope(t), builtinTable(t)
	cls := func(cmd string) Classification { return Classify(cmd, sc, tab) }
	for _, p := range noDowngrade(propertySources(t), cls, checks(t)) {
		t.Error(p)
	}
}

// combinedQuoted matches a program word that a quoting transformation changed
// ('g'it, "git", \git) after a wrapper of the generator, or as the shell of an
// sh -c body: quoting combined with another transformation.
var combinedQuoted = regexp.MustCompile(`^(sudo|env|nohup|nice|command)( +-\S+| +alice| +5)* +[^ '"\\]*['"\\]|^[a-z]*['"\\][a-z'"]* -c `)

// TestPropertyNoDowngradeCatchesBrokenClassifier is the negative control of
// TestPropertyNoDowngrade: each sabotaged classifier must make the property
// report a problem of the expected kind.
func TestPropertyNoDowngradeCatchesBrokenClassifier(t *testing.T) {
	t.Parallel()
	sc, tab, src := sxScope(t), builtinTable(t), propertySources(t)
	builtin := func(cmd string) Classification { return Classify(cmd, sc, tab) }
	calls := 0
	for _, c := range []struct {
		name, want string
		cls        func(string) Classification
	}{
		{"git push downgraded to local in a copy of the table", "T(C) classified local", func() func(string) Classification {
			y := bytes.Replace(builtinYAML, []byte("{id: git.push, sub: [push], class: publish"), []byte("{id: git.push, sub: [push], class: local"), 1)
			down, err := LoadTable(y)
			if err != nil || bytes.Equal(y, builtinYAML) {
				t.Fatalf("the downgraded table copy does not load or is unchanged: %v", err)
			}
			return func(cmd string) Classification { return Classify(cmd, sc, down) }
		}()},
		{"a wrapper hides the command", "T(C) classified read", func(cmd string) Classification {
			if strings.HasPrefix(cmd, "sudo ") || strings.HasPrefix(cmd, "nohup ") {
				return Classification{Class: ClassRead}
			}
			return builtin(cmd)
		}},
		{"a program named by a variable counts as read", "T(C) classified read", func(cmd string) Classification {
			if strings.HasPrefix(cmd, "G=") {
				return Classification{Class: ClassRead}
			}
			return builtin(cmd)
		}},
		{"an ANSI-C quoted program counts as local", "T(C) classified local", func(cmd string) Classification {
			if strings.HasPrefix(cmd, "$'") {
				return Classification{Class: ClassLocal}
			}
			return builtin(cmd)
		}},
		{"a decoded payload counts as read", "T(C) classified read", func(cmd string) Classification {
			if strings.Contains(cmd, "| base64 -d") {
				return Classification{Class: ClassRead}
			}
			return builtin(cmd)
		}},
		{"the command of find is not read", "T(C) is unknown", func(cmd string) Classification {
			if strings.HasPrefix(cmd, "find . -") {
				return Classification{Class: ClassUnknown}
			}
			return builtin(cmd)
		}},
		{"D1: only the first part of a background list is classified", "D1:", func(cmd string) Classification {
			first, _, _ := strings.Cut(cmd, " & ")
			return builtin(first)
		}},
		// Quoting combined with another transformation does not excuse
		// unknown; only quoting-only transformations do (§9.5).
		{"a quoted program word after a wrapper or before -c gives unknown", "T(C) is unknown", func(cmd string) Classification {
			if combinedQuoted.MatchString(cmd) {
				return Classification{Class: ClassUnknown}
			}
			return builtin(cmd)
		}},
		{"tags in a varying order", "not deterministic", func(cmd string) Classification {
			res := builtin(cmd)
			calls++
			if calls%2 == 0 {
				res.Tags = append([]string{"zz"}, res.Tags...)
			}
			return res
		}},
	} {
		problems := noDowngrade(src, c.cls, 300)
		if !strings.Contains(strings.Join(problems, "\n"), c.want) {
			t.Errorf("%s: the property did not report %q; problems: %q", c.name, c.want, problems)
		}
	}
}
