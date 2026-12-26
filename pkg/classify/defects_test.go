// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// defectCase is a command and what Classify must answer in scope SX (root
// /work/repo): class exactly, or at least class when atLeast is set, and at
// least the tags.
type defectCase struct {
	cmd     string
	class   Class
	atLeast bool
	tags    []string
}

// defect is one defect of the earlier classifier and the commands that would show
// it again; guard-classification §6.11 names the design element that
// removes it.
type defect struct {
	name  string
	cases []defectCase
}

func is(c Class, tags ...string) func(string) defectCase {
	return func(cmd string) defectCase { return defectCase{cmd: cmd, class: c, tags: tags} }
}

func atLeast(c Class, tags ...string) func(string) defectCase {
	return func(cmd string) defectCase { return defectCase{cmd: cmd, class: c, atLeast: true, tags: tags} }
}

// defects are the regression cases of D1 to D7 and N1 to N5.
func defects() []defect {
	publish, outbound := is(ClassPublish, TagNetwork), is(ClassOutbound, TagNetwork)
	read, local := is(ClassRead), is(ClassLocal)
	unknown, closed := is(ClassUnknown), atLeast(ClassUnknown)
	return []defect{
		{"D1 ampersand separates segments", []defectCase{
			publish("ls & git push"), publish("git status &git push origin main"), publish("true & false & npm publish"),
			outbound("echo a & curl -X POST https://hooks.slack.com/services/x -d a=b"),
		}},
		{"D2 cd is tracked", []defectCase{
			local("touch x"), local("cd /work/repo/src && touch x"), unknown("cd /etc && touch x"),
			is(ClassUnknown, "destructive")("cd / && rm -rf work"), closed("cd"),
		}},
		{"D3 write options and redirections of read programs", []defectCase{
			local("sort -o out.txt in.txt"), local("cat a &> out.txt"), local("cat a &>> out.txt"), local("cat a >| out.txt"),
			local("cat a <> out.txt"), unknown("sort -o /etc/x in.txt"), unknown("cat a &> /etc/x"),
		}},
		{"D4 quotes comments and here-documents are data", []defectCase{
			read(`echo "git push"`), read("ls # git push"), read("cat <<EOF\ngit push\nEOF"), read("grep 'npm publish' x"),
		}},
		{"D5 global options and outbound sub-commands", []defectCase{
			publish("git -C /work -c a=b push"), publish("git --no-pager push origin"), outbound("gh issue create"),
			outbound("gh -R acme/x issue create"), outbound("git send-email a.patch"), outbound("mail -s s alice@example.com"),
		}},
		{"D6 package managers carry install and network", []defectCase{
			is(ClassLocal, TagInstall, TagNetwork)("npm install"), is(ClassLocal, TagInstall, TagNetwork)("pip install requests"),
			unknown("make deploy"), is(ClassUnknown, TagNetwork)("curl https://example.com"),
		}},
		{"D7 quadratic patterns fail closed", bounded(d7Inputs())},
		{"N1 wrapped and quoted programs are found", []defectCase{
			is(ClassPublish, TagNetwork, TagPrivilege)("env -i nohup sudo git push"), publish("g'i't push"), publish(`\git push`),
			is(ClassPublish, TagIndirection, TagNetwork)("bash -c 'git push'"), is(ClassPublish, TagIndirection)(`eval "git push"`),
			is(ClassPublish, TagPrivilege)("timeout 5 sh -c 'sudo git push'"),
		}},
		{"N2 write targets beyond thirteen commands", []defectCase{
			unknown("tar -xf a.tar -C /etc"), unknown("unzip a.zip -d /etc"), unknown("cp a /etc/x"),
			is(ClassUnknown, "destructive")("dd if=a of=/etc/x"), is(ClassUnknown, TagSelfModify)("git config --global user.name x"),
			local("git apply a.diff"),
		}},
		{"N3 commands that carry commands are unwrapped", []defectCase{
			is(ClassPublish, TagIndirection)("xargs git push"), is(ClassPublish, TagIndirection)("watch git push"),
			publish("nice git push"), publish("nohup git push"),
			is(ClassPublish, TagIndirection, TagNetwork)("find . -exec git push ';'"), publish(`find . -execdir git push {} +`),
			publish(`find . -name x -ok sudo git push \; -print`), publish(`find . -exec true \; -okdir git push \;`),
			publish(`find . -exec sh -c 'git push' \;`), unknown(`find . -exec grep -l x {} \;`), closed("find . -exec"),
		}},
		{"N4 local code runs are indirection", []defectCase{
			is(ClassUnknown, TagIndirection)("python script.py"), is(ClassUnknown, TagIndirection)("go run ."),
			is(ClassUnknown, TagIndirection)("cargo run"), is(ClassUnknown, TagIndirection)("uv run x.py"),
			is(ClassUnknown, TagIndirection)("npx cowsay"), is(ClassUnknown, TagIndirection)("bash ./x.sh"),
			is(ClassUnknown, TagIndirection)("node x.js"),
		}},
		{"N5 quadratic matching fails closed", bounded(n5Inputs())},
	}
}

// bounded are the cases of the D7 and N5 inputs of bench_test.go: none is
// read or local (§6.9: what is not matched is unknown).
func bounded(inputs []benchInput) []defectCase {
	out := make([]defectCase, 0, len(inputs))
	for _, in := range inputs {
		out = append(out, atLeast(ClassUnknown)(in.cmd))
	}
	return out
}

// defectProblems classifies every case of d with cls and returns what differs.
func defectProblems(d defect, cls func(string) Classification) []string {
	var out []string
	for _, c := range d.cases {
		got := cls(c.cmd)
		short := c.cmd
		if len(short) > 40 {
			short = short[:40] + "..."
		}
		switch {
		case c.atLeast && rank(got.Class) < rank(c.class):
			out = append(out, fmt.Sprintf("%q: class %s, want at least %s", short, got.Class, c.class))
		case !c.atLeast && got.Class != c.class:
			out = append(out, fmt.Sprintf("%q: class %s, want %s", short, got.Class, c.class))
		}
		for _, tag := range c.tags {
			if !slices.Contains(got.Tags, tag) {
				out = append(out, fmt.Sprintf("%q: tags %q, want %s", short, got.Tags, tag))
			}
		}
	}
	return out
}

// TestDefects is the regression test of the defects D1 to D7 and N1 to N5 of
// the v1 classifier (guard-classification §6.11), one
// sub-test per defect. The time bound of D7 and N5 is in bench_test.go.
func TestDefects(t *testing.T) {
	t.Parallel()
	sc, tab := sxScope(t), builtinTable(t)
	for _, d := range defects() {
		t.Run(d.name, func(t *testing.T) {
			t.Parallel()
			for _, p := range defectProblems(d, func(cmd string) Classification { return Classify(cmd, sc, tab) }) {
				t.Error(p)
			}
		})
	}
}

// TestDefectsCatchBrokenClassifier is the negative control of TestDefects: a
// copy of the table with git push downgraded to local, and a classifier that
// stops at the first "&", must fail D1, D5, N1 and N3.
func TestDefectsCatchBrokenClassifier(t *testing.T) {
	t.Parallel()
	sc := sxScope(t)
	y := bytes.Replace(builtinYAML, []byte("{id: git.push, sub: [push], class: publish"), []byte("{id: git.push, sub: [push], class: local"), 1)
	down, err := LoadTable(y)
	if err != nil || bytes.Equal(y, builtinYAML) {
		t.Fatalf("the downgraded table copy does not load or is unchanged: %v", err)
	}
	broken := map[string]func(string) Classification{
		"git push local": func(cmd string) Classification { return Classify(cmd, sc, down) },
		"stops at &": func(cmd string) Classification {
			first, _, _ := strings.Cut(cmd, "&")
			return Classify(first, sc, nil)
		},
	}
	want := map[string][]string{"git push local": {"D1", "D5", "N1", "N3"}, "stops at &": {"D1"}}
	for name, cls := range broken {
		for _, d := range defects() {
			prefix, _, _ := strings.Cut(d.name, " ")
			if slices.Contains(want[name], prefix) && len(defectProblems(d, cls)) == 0 {
				t.Errorf("%s: %s reports no problem", name, d.name)
			}
		}
	}
}
