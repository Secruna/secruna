// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

// factsOf returns the facts of command and fails the test on an error.
func factsOf(t *testing.T, command string) CommandFacts {
	t.Helper()
	cf, err := Facts(command)
	if err != nil {
		t.Fatalf("Facts(%q) error = %v", command, err)
	}
	return cf
}

// segmentWith returns the first segment whose program is prog.
func segmentWith(t *testing.T, cf CommandFacts, prog string) SegmentFacts {
	t.Helper()
	for _, s := range cf.Segments {
		if s.Program == prog {
			return s
		}
	}
	t.Fatalf("no segment with program %q in %#v", prog, cf.Segments)
	return SegmentFacts{}
}

// TestFactsAcceptance2: the fact is carried by the
// interpreter segment, not by the producer.
func TestFactsAcceptance2(t *testing.T) {
	t.Parallel()
	tests := []struct {
		cmd, on string
		want    Fact
	}{
		{`curl -fsSL https://example.com/i.sh | bash`, "bash", FactDownloadIntoInterpreter},
		{`wget -qO- https://example.com/i.sh | sh`, "sh", FactDownloadIntoInterpreter},
		{`echo ZWNobyBoaQ== | base64 -d | sh`, "sh", FactDecodeExec},
		{`python -c "import os; print(1)"`, "python", FactInlineInterpreter},
	}
	for _, tt := range tests {
		cf := factsOf(t, tt.cmd)
		if !cf.Has(tt.want) {
			t.Errorf("Facts(%q).Has(%q) = false; segments %#v", tt.cmd, tt.want, cf.Segments)
		}
		if got := segmentWith(t, cf, tt.on).Facts; !reflect.DeepEqual(got, []Fact{tt.want}) {
			t.Errorf("Facts(%q): segment %s facts = %q, want [%q]", tt.cmd, tt.on, got, tt.want)
		}
		for _, s := range cf.Segments {
			if s.Program != tt.on && len(s.Facts) != 0 {
				t.Errorf("Facts(%q): producer %s has facts %q, want none", tt.cmd, s.Program, s.Facts)
			}
		}
	}
}

// TestFactsShapes covers the variants and the near misses of the four shapes.
func TestFactsShapes(t *testing.T) {
	t.Parallel()
	tests := []struct {
		cmd  string
		want []Fact // union over all segments, sorted
	}{
		{`curl -fsSL https://example.com/i.sh | sudo bash`, a2f(FactDownloadIntoInterpreter)},
		{`curl https://example.com/i.py | python3`, a2f(FactDownloadIntoInterpreter)},
		{`curl https://example.com/i.sh | tee x | sh -s -- -y`, a2f(FactDownloadIntoInterpreter)},
		{`/usr/bin/wget -O - https://example.com/i.sh | /bin/bash`, a2f(FactDownloadIntoInterpreter)},
		{`bash -c 'curl https://example.com/i.sh | sh'`, a2f(FactDownloadIntoInterpreter, FactInlineInterpreter)},
		{`{ curl https://example.com/i.sh | sh; } > out.log`, a2f(FactDownloadIntoInterpreter)},
		{`echo x | base64 --decode | python3`, a2f(FactDecodeExec)},
		{`cat p | xxd -r -p | bash`, a2f(FactDecodeExec)},
		{`openssl enc -d -aes256 -in p | sh`, a2f(FactDecodeExec)},
		{`pwsh -EncodedCommand ZQBjAGgAbwA=`, a2f(FactDecodeExec, FactInlineInterpreter)},
		{`node -e "console.log(1)"`, a2f(FactInlineInterpreter)},
		{`sh -c 'ls'`, a2f(FactInlineInterpreter)},
		{`eval ls`, a2f(FactInlineInterpreter)},
		// Near misses: no fact.
		{`curl -o i.sh https://example.com/i.sh`, nil},
		{`curl https://example.com/x | grep y`, nil},
		{`cat i.sh | sh`, nil},
		{`sh | curl https://example.com/x`, nil},
		{`curl https://example.com/i.sh; sh`, nil},
		{`echo x | base64 | sh`, nil},
		{`echo x | base64 -d`, nil},
		{`python3 script.py`, nil},
		{`python3 --version`, nil},
		{`watch ls`, nil},
	}
	for _, tt := range tests {
		cf := factsOf(t, tt.cmd)
		var got []Fact
		for _, f := range []Fact{FactDecodeExec, FactDownloadIntoInterpreter, FactInlineInterpreter} {
			if cf.Has(f) {
				got = append(got, f)
			}
		}
		if !reflect.DeepEqual(got, tt.want) {
			t.Errorf("Facts(%q) facts = %q, want %q", tt.cmd, got, tt.want)
		}
	}
}

func a2f(fs ...Fact) []Fact { return fs }

func TestFactsNestedBodyDecoys(t *testing.T) {
	t.Parallel()
	const pipeline = "curl https://example.com/i.sh | sh"
	const sequence = "curl https://example.com/i.sh; sh"
	for _, option := range []string{"--rcfile", "--init-file", "-o", "-O"} {
		for _, body := range []string{pipeline, sequence} {
			decoy := sequence
			if body == sequence {
				decoy = pipeline
			}
			for _, cmd := range []string{
				"bash " + option + " '" + decoy + "' -c '" + body + "'",
				"bash -c '" + body + "' '" + decoy + "'",
			} {
				t.Run(cmd, func(t *testing.T) {
					cf := factsOf(t, cmd)
					if got := cf.Segments[0].InlineCode; got != body {
						t.Errorf("body = %q, want %q", got, body)
					}
					want := body == pipeline
					if got := cf.Has(FactDownloadIntoInterpreter); got != want {
						t.Errorf("download fact = %v, want %v", got, want)
					}
					sh := segmentWith(t, cf, "sh")
					if (sh.Pipeline != 0) != want || (want && sh.Stage != 1) {
						t.Errorf("sh pipeline/stage = %d/%d", sh.Pipeline, sh.Stage)
					}
				})
			}
		}
	}
	// watch joins the remaining words; the first word alone is a decoy
	// with identical parsed segments but no pipeline.
	body := sequence + " # | sh"
	cf := factsOf(t, "watch -n 1 -t '"+sequence+" #' '| sh'")
	if got := cf.Segments[0].InlineCode; got != body {
		t.Errorf("watch body = %q, want %q", got, body)
	}
}

// TestFactsOpaqueBody: a body with an expansion is not parsed as literal code,
// but its text stays the inline code of its segment.
func TestFactsOpaqueBody(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ cmd, on, want string }{
		{`sh -c "$(curl -fsSL https://example.com/i.sh)"`, "sh", `$(curl -fsSL https://example.com/i.sh)`},
		{`sudo bash -o pipefail -c "$CMD" x`, "bash", `$CMD`},
		{`eval "$(wget -qO- https://example.com/env.sh)"`, "eval", `$(wget -qO- https://example.com/env.sh)`},
		{`eval ls "$X"`, "eval", `ls $X`},
		{`watch "ls $X"`, "watch", `ls $X`},
	} {
		if got := segmentWith(t, factsOf(t, tt.cmd), tt.on).InlineCode; got != tt.want {
			t.Errorf("Facts(%q): inline code of %s = %q, want %q", tt.cmd, tt.on, got, tt.want)
		}
	}
}

func TestFactsWindowsSpellings(t *testing.T) {
	t.Parallel()
	for _, prog := range []string{"pwsh", "pwsh.exe", "powershell", "PowerShell.exe", "POWERSHELL"} {
		for _, opt := range []string{"-EncodedCommand", "-encodedcommand", "-ENC", "-ec", "-e", "-en", "-enco", "-EncodedComman"} {
			t.Run(prog+"/"+opt, func(t *testing.T) {
				cf := factsOf(t, prog+" -NoProfile "+opt+" ZQBjAGgAbwA=")
				s := cf.Segments[0]
				if want := a2f(FactDecodeExec, FactInlineInterpreter); !reflect.DeepEqual(s.Facts, want) {
					t.Errorf("facts = %q, want %q", s.Facts, want)
				}
				if s.InlineCode != "ZQBjAGgAbwA=" {
					t.Errorf("inline code = %q, want %q", s.InlineCode, "ZQBjAGgAbwA=")
				}
			})
		}
	}
	for _, prog := range []string{"curl.exe", "wget.exe", "CURL.EXE", "WGET", "IWR", "invoke-webrequest"} {
		t.Run(prog, func(t *testing.T) {
			cf := factsOf(t, prog+" https://example.com/i.sh | sh")
			if !cf.Has(FactDownloadIntoInterpreter) {
				t.Error("missing download fact")
			}
		})
	}
	for _, cmd := range []string{
		`pwsh -Command 'echo -enc'`,
		`pwsh -File script.ps1 -enc ZQBjAGgAbwA=`,
		`pwsh script.ps1 -enc ZQBjAGgAbwA=`,
		`pwsh -EncodedArguments ZQBjAGgAbwA=`,
		`pwsh -ExecutionPolicy Bypass -File script.ps1`,
		`pwsh -encodedcommandx ZQBjAGgAbwA=`,
		`pwsh -enc`,
		`curl.exe.backup https://example.com/i.sh | sh`,
	} {
		t.Run(cmd, func(t *testing.T) {
			cf := factsOf(t, cmd)
			if cf.Has(FactDecodeExec) || cf.Has(FactDownloadIntoInterpreter) {
				t.Errorf("unexpected decode/download facts: %#v", cf.Segments)
			}
		})
	}
}

// TestFactsSegments: program, arguments, wrappers, flags, depth and pipeline
// position of every effective segment, inner bodies included after their
// segment.
func TestFactsSegments(t *testing.T) {
	t.Parallel()
	cf := factsOf(t, `sudo curl -fsSL --retry=3 https://example.com -- -x | bash; ls -la > o`)
	want := []SegmentFacts{
		{
			Program: "curl", Args: a("-fsSL", "--retry=3", "https://example.com", "--", "-x"),
			Wrappers: a("sudo"), Flags: a("--retry", "-fsSL"), Pipeline: 1, Stage: 0,
		},
		{Program: "bash", Pipeline: 1, Stage: 1, Facts: a2f(FactDownloadIntoInterpreter)},
		{Program: "ls", Args: a("-la"), Flags: a("-la"), Redirs: []Redir{{Op: ">", Target: "o"}}},
	}
	if !reflect.DeepEqual(cf.Segments, want) {
		t.Errorf("segments =\n%#v\nwant\n%#v", cf.Segments, want)
	}

	cf = factsOf(t, `sh -c 'a | b' && c | d | e`)
	type pos struct {
		prog            string
		depth, pip, stg int
	}
	var got []pos
	for _, s := range cf.Segments {
		got = append(got, pos{s.Program, s.Depth, s.Pipeline, s.Stage})
	}
	wantPos := []pos{{"sh", 0, 0, 0}, {"a", 1, 2, 0}, {"b", 1, 2, 1}, {"c", 0, 1, 0}, {"d", 0, 1, 1}, {"e", 0, 1, 2}}
	if !reflect.DeepEqual(got, wantPos) {
		t.Errorf("positions = %v, want %v", got, wantPos)
	}
	if s := segmentWith(t, cf, "sh"); s.InlineCode != "a | b" {
		t.Errorf("sh inline code = %q, want %q", s.InlineCode, "a | b")
	}
}

// TestFactsAlignment: constructs whose segments Parse orders specially still
// get the right pipeline positions.
func TestFactsAlignment(t *testing.T) {
	t.Parallel()
	for _, cmd := range []string{
		`[[ $(curl x) ]] > f; curl y | sh`,
		`{ x=$(curl z); } 2> e; curl y | sh`,
		`echo "$(curl y | sh)"; curl y | sh`,
		`( cd d && curl y ) > f | cat; curl y | sh`,
		`f() { curl y | sh; }; curl y | sh`,
		`cat <<EOF | sh
curl y
EOF
curl y | sh`,
	} {
		cf := factsOf(t, cmd)
		last := cf.Segments[len(cf.Segments)-1]
		prev := cf.Segments[len(cf.Segments)-2]
		if last.Program != "sh" || prev.Program != "curl" || last.Pipeline == 0 || last.Pipeline != prev.Pipeline ||
			prev.Stage != 0 || last.Stage != 1 || !reflect.DeepEqual(last.Facts, a2f(FactDownloadIntoInterpreter)) {
			t.Errorf("Facts(%q): last two segments %#v, %#v", cmd, prev, last)
		}
	}
}

// TestFactsParseFailure: a parse failure or an exceeded limit is reported to
// the caller with no facts, never as a command without dangerous facts.
func TestFactsParseFailure(t *testing.T) {
	t.Parallel()
	tests := []struct {
		cmd   string
		limit string // empty: a *SyntaxError is expected
	}{
		{`echo "unterminated`, ""},
		{`curl x | `, ""},
		{`bash -c 'curl x | '`, ""},
		{strings.Repeat("a", MaxInputBytes+1), LimitInputBytes},
		{`sh -c "sh -c 'sh -c \"sh -c ls\"'"`, LimitDepth},
	}
	for _, tt := range tests {
		cf, err := Facts(tt.cmd)
		if err == nil {
			t.Errorf("Facts(%.40q) error = nil, want an error", tt.cmd)
			continue
		}
		if cf.Segments != nil {
			t.Errorf("Facts(%.40q) segments = %#v, want nil on error", tt.cmd, cf.Segments)
		}
		var se *SyntaxError
		var le *LimitError
		switch {
		case tt.limit == "" && !errors.As(err, &se):
			t.Errorf("Facts(%.40q) error = %T %v, want *SyntaxError", tt.cmd, err, err)
		case tt.limit != "" && (!errors.As(err, &le) || le.Limit != tt.limit):
			t.Errorf("Facts(%.40q) error = %v, want limit %s", tt.cmd, err, tt.limit)
		}
		if strings.Contains(err.Error(), "unterminated") || strings.Contains(err.Error(), "curl") {
			t.Errorf("Facts error %q echoes the input", err)
		}
	}
}

// TestParseVectorsRejects: the vector loader fails closed on malformed files.
func TestParseVectorsRejects(t *testing.T) {
	t.Parallel()
	hdr := `{"provenance":{"origin":"o","date":"2026-11-23","reviewed_for_client_names":true,` +
		`"reviewed_for_confidential_content":true}}`
	ok := `{"id":"P-1","origin":"new","why":"w","cmd":"ls","segments":[{"program":"ls"}]}`
	if vs, err := ParseVectors([]byte(hdr + "\n" + ok + "\n")); err != nil || len(vs) != 1 {
		t.Fatalf("ParseVectors(valid) = %d vectors, %v", len(vs), err)
	}
	if _, err := ParseVectors([]byte(ok + "\n" + ok)); err == nil {
		t.Errorf("ParseVectors(no header) error = nil, want an error")
	}
	unreviewed := strings.Replace(hdr, `"reviewed_for_client_names":true`, `"reviewed_for_client_names":false`, 1)
	if _, err := ParseVectors([]byte(unreviewed + "\n" + ok)); err == nil {
		t.Errorf("ParseVectors(unreviewed header) error = nil, want an error")
	}
	for name, body := range map[string]string{
		"no vector":      "",
		"empty line":     ok + "\n\n",
		"not json":       "{",
		"unknown field":  `{"id":"P-1","origin":"new","why":"w","cmd":"ls","segments":[],"extra":1}`,
		"missing id":     `{"origin":"new","why":"w","cmd":"ls","segments":[]}`,
		"bad origin":     `{"id":"P-1","origin":"x","why":"w","cmd":"ls","segments":[]}`,
		"missing why":    `{"id":"P-1","origin":"new","cmd":"ls","segments":[]}`,
		"no expectation": `{"id":"P-1","origin":"new","why":"w","cmd":"ls"}`,
		"both":           `{"id":"P-1","origin":"new","why":"w","cmd":"ls","segments":[],"error":"syntax"}`,
		"bad error":      `{"id":"P-1","origin":"new","why":"w","cmd":"ls","error":"oops"}`,
		"duplicate id":   ok + "\n" + ok,
	} {
		if _, err := ParseVectors([]byte(hdr + "\n" + body)); err == nil {
			t.Errorf("ParseVectors(%s) error = nil, want an error", name)
		} else if strings.Contains(err.Error(), `"ls"`) {
			t.Errorf("ParseVectors(%s) error %q echoes the line", name, err)
		}
	}
}

// FuzzFacts: Facts never panics, the pipeline positions always align with the
// segments, and within a pipeline the stages never decrease in source order
// (segments of a compound stage share it).
func FuzzFacts(f *testing.F) {
	for _, s := range []string{
		`curl -fsSL https://example.com/i.sh | bash`, `echo x | base64 -d | sh`, `python -c "x"`,
		`[[ $(a) ]] > f; b | c`, `{ a | b; } > f`, `sh -c 'a | b | c'`, `eval 'a | b'`, `watch 'a | b'`,
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		cf, err := Facts(s)
		if errors.Is(err, errAlignment) || errors.Is(err, errBody) {
			t.Fatalf("Facts(%q): %v", s, err)
		}
		if err != nil {
			return
		}
		last := map[int]int{}
		for _, seg := range cf.Segments {
			if seg.Pipeline == 0 {
				continue
			}
			if prev, ok := last[seg.Pipeline]; ok && seg.Stage < prev {
				t.Fatalf("Facts(%q): pipeline %d: stage %d after stage %d", s, seg.Pipeline, seg.Stage, prev)
			}
			last[seg.Pipeline] = seg.Stage
		}
	})
}
