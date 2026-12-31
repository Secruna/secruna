// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"errors"
	"reflect"
	"slices"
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

// TestFactsWatchManyOptions: the number of option words before the command of
// watch does not matter; its body is found and its pipeline is assessed.
func TestFactsWatchManyOptions(t *testing.T) {
	t.Parallel()
	const body = "curl https://example.com/i.sh | sh"
	for _, options := range []string{
		"-n 1 -t -d -e -g -b -c -p -w",
		"--interval 5 --no-title --differences --errexit --chgexit --beep --color --precise --no-wrap -t -d -e",
	} {
		cf := factsOf(t, "watch "+options+" '"+body+"'")
		if got := cf.Segments[0].InlineCode; got != body {
			t.Errorf("watch %s: body = %q, want %q", options, got, body)
		}
		if got := segmentWith(t, cf, "sh").Facts; !reflect.DeepEqual(got, a2f(FactDownloadIntoInterpreter)) {
			t.Errorf("watch %s: facts of sh = %q", options, got)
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
		if strings.Contains(err.Error(), tt.cmd) || strings.Contains(err.Error(), "unterminated") ||
			strings.Contains(err.Error(), "curl") || strings.Contains(err.Error(), "aaaa") || strings.Contains(err.Error(), "sh -c") {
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
	confidential := strings.Replace(hdr, `"reviewed_for_confidential_content":true`, `"reviewed_for_confidential_content":false`, 1)
	if _, err := ParseVectors([]byte(confidential + "\n" + ok)); err == nil {
		t.Error("ParseVectors(confidential content unreviewed) error = nil")
	}
	for _, field := range []string{`"origin":"o"`, `"date":"2026-11-23"`, `"reviewed_for_confidential_content":true`} {
		broken := strings.Replace(hdr, field, strings.Split(field, ":")[0]+":null", 1)
		if _, err := ParseVectors([]byte(broken + "\n" + ok)); err == nil {
			t.Errorf("ParseVectors(header without %s) error = nil", field)
		}
	}
	for name, broken := range map[string]string{
		"date not a date":         strings.Replace(hdr, "2026-11-23", "last week", 1),
		"date out of range":       strings.Replace(hdr, "2026-11-23", "2026-02-30", 1),
		"date with time":          strings.Replace(hdr, "2026-11-23", "2026-11-23T00:00:00Z", 1),
		"blank origin":            strings.Replace(hdr, `"origin":"o"`, `"origin":" "`, 1),
		"unknown header field":    strings.Replace(hdr, `"origin":"o"`, `"origin":"o","extra":1`, 1),
		"unknown top-level field": strings.TrimSuffix(hdr, "}") + `,"extra":1}`,
		"data after the header":   hdr + " " + ok,
	} {
		if _, err := ParseVectors([]byte(broken + "\n" + ok)); err == nil {
			t.Errorf("ParseVectors(header: %s) error = nil, want an error", name)
		}
	}
	for name, body := range map[string]string{
		"two vectors on a line":  ok + " " + strings.Replace(ok, "P-1", "P-2", 1),
		"data after a vector":    ok + " x",
		"pipeline without stage": `{"id":"P-1","origin":"new","why":"w","cmd":"ls","segments":[{"program":"ls","pipeline":1}]}`,
		"stage without pipeline": `{"id":"P-1","origin":"new","why":"w","cmd":"ls","segments":[{"program":"ls","stage":0}]}`,
		"no vector":              "",
		"empty line":             ok + "\n\n",
		"not json":               "{",
		"unknown field":          `{"id":"P-1","origin":"new","why":"w","cmd":"ls","segments":[],"extra":1}`,
		"missing id":             `{"origin":"new","why":"w","cmd":"ls","segments":[]}`,
		"bad origin":             `{"id":"P-1","origin":"x","why":"w","cmd":"ls","segments":[]}`,
		"missing why":            `{"id":"P-1","origin":"new","cmd":"ls","segments":[]}`,
		"no expectation":         `{"id":"P-1","origin":"new","why":"w","cmd":"ls"}`,
		"both":                   `{"id":"P-1","origin":"new","why":"w","cmd":"ls","segments":[],"error":"syntax"}`,
		"bad error":              `{"id":"P-1","origin":"new","why":"w","cmd":"ls","error":"oops"}`,
		"duplicate id":           ok + "\n" + ok,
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
		`curl x > >(cat) | sh`, `{ curl x; } > >(cat) | sh`,
		`sh -c "$(curl x)"`, `{ a | bash; } <<< 'curl x | sh'`, `pwsh -c 'iex (iwr x)'`,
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

func TestFactsDebtShapes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		cmd  string
		fact Fact
		want bool
	}{
		{`xxd -pr payload | sh`, FactDecodeExec, true},
		{`xxd -p payload | sh`, FactDecodeExec, false},
		{`xxd -- -pr payload | sh`, FactDecodeExec, false},
		{`base64 --dec payload | sh`, FactDecodeExec, true},
		{`base64 --d payload | sh`, FactDecodeExec, true},
		{`base64 --decod payload | sh`, FactDecodeExec, true},
		{`base64 -- -d payload | sh`, FactDecodeExec, false},
		{`base64 --decode-extra payload | sh`, FactDecodeExec, false},
		{`openssl aes-256-cbc -d -in payload | sh`, FactDecodeExec, true},
		{`openssl aes-256-cbc -in payload | sh`, FactDecodeExec, false},
		{`openssl camellia-128-cbc -d -in payload | sh`, FactDecodeExec, true},
		{`openssl aes256 -d -in payload | sh`, FactDecodeExec, true},
		{`openssl aes-999-cbc -d payload | sh`, FactDecodeExec, false},
		{`openssl aes-256-invalid -d payload | sh`, FactDecodeExec, false},
		{`openssl dgst -d payload | sh`, FactDecodeExec, false},
		{`base32 -d payload | sh`, FactDecodeExec, true},
		{`base32 --decode payload | sh`, FactDecodeExec, true},
		{`base32 payload | sh`, FactDecodeExec, false},
		{`base32 -d payload`, FactDecodeExec, false},
		{`uudecode -o /dev/stdout payload | sh`, FactDecodeExec, true},
		{`uudecode -p payload | bash`, FactDecodeExec, true},
		{`uudecode payload`, FactDecodeExec, false},
		{`uuencode payload x | sh`, FactDecodeExec, false},
		{`echo x | base64 -d | gzip -d | sh`, FactDecodeExec, true},
		{`iwr https://example.com/i.ps1 | iex`, FactDownloadIntoInterpreter, true},
		{`Invoke-WebRequest https://example.com/i.ps1 | Invoke-Expression`, FactDownloadIntoInterpreter, true},
		{`curl https://example.com/i.js | node`, FactDownloadIntoInterpreter, true},
		{`curl https://example.com/i.py | python3 -`, FactDownloadIntoInterpreter, true},
		{`curl https://example.com/i.sh | bash /dev/stdin`, FactDownloadIntoInterpreter, true},
		{`curl https://example.com/i.sh | bash script.sh /dev/stdin`, FactDownloadIntoInterpreter, false},
		{`base64 -d payload | iex`, FactDecodeExec, true},
		{`powershell -ec ZQ==`, FactDecodeExec, true},
		{`PowerShell.exe -EC ZQ==`, FactDecodeExec, true},
		{`pwsh.exe -EncodedCommand ZQ==`, FactDecodeExec, true},
		{`pwsh -enc ZQ==`, FactDecodeExec, true},
		{`pwsh -Command x`, FactDecodeExec, false},
		{`iwr https://example.com/i.ps1 | pwsh -`, FactDownloadIntoInterpreter, true},
		{`iwr https://example.com/i.ps1 | pwsh -Command -`, FactDownloadIntoInterpreter, true},
		{`iwr https://example.com/i.ps1 | pwsh -File -`, FactDownloadIntoInterpreter, true},
		{`iwr https://example.com/i.ps1 | pwsh -File x.ps1`, FactDownloadIntoInterpreter, false},
		{`curl https://example.com/i.sh | bash -c sh`, FactDownloadIntoInterpreter, true},
		{`curl https://example.com/i.sh | bash -c 'sh -c python3'`, FactDownloadIntoInterpreter, true},
		{`base64 -d payload | sh -c 'eval sh'`, FactDecodeExec, true},
		{`curl https://example.com/i.sh | bash -c 'echo x | sh'`, FactDownloadIntoInterpreter, false},
		{`curl https://example.com/i.sh | bash -c 'cat > f'`, FactDownloadIntoInterpreter, false},
		{`bash -c sh`, FactDownloadIntoInterpreter, false},
		{`curl https://example.com/i.sh | . /dev/stdin`, FactDownloadIntoInterpreter, true},
		{`curl https://example.com/i.sh | source /dev/fd/0`, FactDownloadIntoInterpreter, true},
		{`curl https://example.com/i.sh | . ./env.sh`, FactDownloadIntoInterpreter, false},
		{`curl https://example.com/i.sh | . ./env.sh /dev/stdin`, FactDownloadIntoInterpreter, false},
		{`curl https://example.com/i.sh | source`, FactDownloadIntoInterpreter, false},
		{`openssl des-ede3-cbc -d -in payload | sh`, FactDecodeExec, true},
		{`openssl des-cbc -d -in payload | sh`, FactDecodeExec, true},
		{`openssl bf-cbc -d -in payload | sh`, FactDecodeExec, true},
		{`openssl rc4 -d -in payload | sh`, FactDecodeExec, true},
		{`openssl rc2-40-cbc -d -in payload | sh`, FactDecodeExec, true},
		{`openssl aria-256-ctr -d -in payload | sh`, FactDecodeExec, true},
		{`openssl sm4-cbc -d -in payload | sh`, FactDecodeExec, true},
		{`openssl camellia256 -d -in payload | sh`, FactDecodeExec, true},
		{`openssl des-ede3-cbc -in payload | sh`, FactDecodeExec, false},
		{`openssl des-unknown -d payload | sh`, FactDecodeExec, false},
		{`openssl desk -d payload | sh`, FactDecodeExec, false},
		{`openssl rsa -d payload | sh`, FactDecodeExec, false},
		{`openssl -d payload | sh`, FactDecodeExec, false},
	} {
		t.Run(tc.cmd, func(t *testing.T) {
			if got := factsOf(t, tc.cmd).Has(tc.fact); got != tc.want {
				t.Errorf("Has(%s) = %v, want %v", tc.fact, got, tc.want)
			}
		})
	}
}

func TestFactsExecutionFlags(t *testing.T) {
	t.Parallel()
	for _, prog := range []string{"nc", "ncat", "netcat", "nc.traditional", "nc.openbsd", "nc.exe", "NCAT.EXE"} {
		for _, args := range []string{"-lve sh", "-lve/bin/sh", "-n -ve sh", "-Nve sh", "-Clve sh", "-bve sh"} {
			flags := factsOf(t, prog+" "+args).Segments[0].Flags
			if !slices.Contains(flags, "-e") {
				t.Errorf("%s %s: flags %q lack -e", prog, args, flags)
			}
		}
		for _, args := range []string{"-- -lve sh", "-s example.com", "-p service", "-s -lve", "--exec=sh"} {
			flags := factsOf(t, prog+" "+args).Segments[0].Flags
			if slices.Contains(flags, "-e") {
				t.Errorf("%s %s: unexpected -e in %q", prog, args, flags)
			}
		}
	}
}

// TestFactsPowerShellOptions: PowerShell accepts any unambiguous prefix of an
// option after -, -- or /, so the options before the code do not hide it, and
// the value of an option is never read as code.
func TestFactsPowerShellOptions(t *testing.T) {
	t.Parallel()
	encoded := a2f(FactDecodeExec, FactInlineInterpreter)
	inline := a2f(FactInlineInterpreter)
	for _, tc := range []struct {
		args string
		want []Fact
	}{
		{`-nop -exec bypass -enc ZQ==`, encoded},
		{`-NoP -NonI -W Hidden -Exec Bypass -Enc ZQ==`, encoded},
		{`-nopr -win hidden -enc ZQ==`, encoded},
		{`-Version 2 -enc ZQ==`, encoded},
		{`-v 2 -enc ZQ==`, encoded},
		{`-l -i -enc ZQ==`, encoded},
		{`-settings s.json -wo d -config c -cus p -enc ZQ==`, encoded},
		{`-if text -of text -enc ZQ==`, encoded},
		{`/enc ZQ==`, encoded},
		{`/nop --enc ZQ==`, encoded},
		{`-exec bypass -c ls`, inline},
		{`-exec bypass -comm ls`, inline},
		{`-cwa ls x`, inline},
		{`-CommandWithArgs ls x`, inline},
		// Near misses: no fact.
		{`-exec bypass -File x.ps1`, nil},
		{`-exec bypass -fi x.ps1 -enc ZQ==`, nil},
		{`-exec -enc`, nil},
		{`-win -enc ZQ==`, nil},
		{`-exec`, nil},
		{`-encodeda ZQ==`, nil},
		{`-help -enc ZQ==`, nil},
		{`-no -enc ZQ==`, nil},
		{`-executionpolicyx bypass -enc ZQ==`, nil},
		{`/opt/x.ps1 -enc ZQ==`, nil},
		{`-- -enc ZQ==`, nil},
	} {
		t.Run(tc.args, func(t *testing.T) {
			if got := factsOf(t, "powershell "+tc.args).Segments[0].Facts; !reflect.DeepEqual(got, tc.want) {
				t.Errorf("facts = %q, want %q", got, tc.want)
			}
		})
	}
	for _, cmd := range []string{
		`iwr https://example.com/i.ps1 | powershell -nop -exec bypass -`,
		`iwr https://example.com/i.ps1 | powershell -exec bypass -c -`,
		`iwr https://example.com/i.ps1 | powershell -exec bypass -fi -`,
	} {
		if !factsOf(t, cmd).Has(FactDownloadIntoInterpreter) {
			t.Errorf("Facts(%q): missing download fact", cmd)
		}
	}
}

func TestFactsInternalFailures(t *testing.T) {
	t.Parallel()
	const cmd = `curl https://example.com/i.sh > >(cat) | sh`
	for _, tc := range []struct {
		name   string
		mutate func([]Effective) []Effective
		want   error
	}{
		{"count", func(es []Effective) []Effective { return es[:1] }, errAlignment},
		{"same count reordered", func(es []Effective) []Effective { es[0], es[1] = es[1], es[0]; return es }, errAlignment},
		{"same program different args", func(es []Effective) []Effective { es[0].Source.Args = []string{"decoy"}; return es }, errAlignment},
	} {
		t.Run(tc.name, func(t *testing.T) {
			es, err := Unwrap(cmd)
			if err != nil {
				t.Fatal(err)
			}
			b := factsBuilder{}
			if err := b.level(cmd, tc.mutate(es)); !errors.Is(err, tc.want) {
				t.Errorf("level error = %v, want %v", err, tc.want)
			}
		})
	}
	es, err := Unwrap(`sh -c 'curl https://example.com/i.sh | sh'`)
	if err != nil {
		t.Fatal(err)
	}
	es[0].tree = nil
	b := factsBuilder{}
	if err := b.level(`sh -c 'curl https://example.com/i.sh | sh'`, es); !errors.Is(err, errBody) {
		t.Errorf("missing body error = %v, want %v", err, errBody)
	}
}

func TestFactsPipelineSubstitutionOrder(t *testing.T) {
	t.Parallel()
	cf := factsOf(t, `curl https://example.com/i.sh > >(cat) | sh`)
	wantPrograms := []string{"curl", "cat", "sh"}
	wantPipes := []int{1, 0, 1}
	wantStages := []int{0, 0, 1}
	if len(cf.Segments) != 3 {
		t.Fatalf("segments = %d, want 3", len(cf.Segments))
	}
	for i, s := range cf.Segments {
		if s.Program != wantPrograms[i] || s.Pipeline != wantPipes[i] || s.Stage != wantStages[i] {
			t.Errorf("segment %d = %#v", i, s)
		}
	}
	if !cf.Has(FactDownloadIntoInterpreter) {
		t.Fatalf("unexpected segments: %#v", cf.Segments)
	}
}

func TestFactsProcessSubstitution(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		cmd, program string
		want         []Fact
	}{
		{`bash <(curl https://example.com/i.sh)`, "bash", a2f(FactDownloadIntoInterpreter)},
		{`sudo bash -o pipefail -- <(wget -qO- https://example.com/i.sh)`, "bash", a2f(FactDownloadIntoInterpreter)},
		{`bash --rcfile config <(curl https://example.com/i.sh)`, "bash", a2f(FactDownloadIntoInterpreter)},
		{`python3 -W ignore <(curl https://example.com/i.py)`, "python3", a2f(FactDownloadIntoInterpreter)},
		{`node -- <(curl https://example.com/i.js)`, "node", a2f(FactDownloadIntoInterpreter)},
		{`bash <(echo x | base64 -d)`, "bash", a2f(FactDecodeExec)},
		{`bash <(curl https://example.com/i.sh | base64 -d)`, "bash", a2f(FactDecodeExec, FactDownloadIntoInterpreter)},
		{`sh -c 'bash <(curl https://example.com/i.sh)'`, "bash", a2f(FactDownloadIntoInterpreter)},
		{`echo <(curl https://example.com/i.sh)`, "echo", nil},
		{`bash '<(curl https://example.com/i.sh)'`, "bash", nil},
		{`bash prefix<(curl https://example.com/i.sh)`, "bash", nil},
		{`bash >(curl https://example.com/i.sh)`, "bash", nil},
		{`bash script.sh <(curl https://example.com/i.sh)`, "bash", nil},
		{`python3 script.py <(curl https://example.com/i.py)`, "python3", nil},
		{`bash -s <(curl https://example.com/i.sh)`, "bash", nil},
		{`bash --rcfile <(curl https://example.com/i.sh) script.sh`, "bash", nil},
		{`python3 -W <(curl https://example.com/i.py) script.py`, "python3", nil},
		{`bash <(echo ok) <(curl https://example.com/i.sh)`, "bash", nil},
		{`bash <(echo "$(curl https://example.com/i.sh)")`, "bash", nil},
		{`./bash <(curl https://example.com/i.sh)`, "bash", nil},
	} {
		t.Run(tc.cmd, func(t *testing.T) {
			got := segmentWith(t, factsOf(t, tc.cmd), tc.program).Facts
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("facts = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestFactsAdditionalDownloaders(t *testing.T) {
	t.Parallel()
	for _, program := range []string{"http", "https", "xh", "xhs", "aria2c", "/usr/bin/xh", "XH.EXE"} {
		for _, suffix := range []string{" | sh", " | python3", " | cat", "; sh"} {
			cmd := program + " https://example.com/i.sh" + suffix
			want := suffix == " | sh" || suffix == " | python3"
			if got := factsOf(t, cmd).Has(FactDownloadIntoInterpreter); got != want {
				t.Errorf("Facts(%q).Has(download) = %v, want %v", cmd, got, want)
			}
		}
	}
	for _, program := range []string{"http-server", "xh.backup", "aria2c-helper"} {
		if factsOf(t, program+" https://example.com/i.sh | sh").Has(FactDownloadIntoInterpreter) {
			t.Errorf("unexpected downloader: %s", program)
		}
	}
}

func TestFactsPreservesOptionWordsAndBodies(t *testing.T) {
	t.Parallel()
	args := []string{"-fsSL", "-x=value", "--retry=3", "--", "-ignored"}
	s := factsOf(t, "curl "+strings.Join(args, " ")).Segments[0]
	if !reflect.DeepEqual(s.Args, args) || !reflect.DeepEqual(s.Flags, a("--retry", "-fsSL", "-x=value")) {
		t.Errorf("args/flags = %q/%q", s.Args, s.Flags)
	}
	for _, cmd := range []string{`eval 'echo  one' 'two'`, `watch 'echo  one' 'two'`} {
		if got := factsOf(t, cmd).Segments[0].InlineCode; got != "echo  one two" {
			t.Errorf("Facts(%q).InlineCode = %q", cmd, got)
		}
	}
	if !factsOf(t, `curl -o script.sh https://example.com/i.sh | sh`).Has(FactDownloadIntoInterpreter) {
		t.Error("file-writing download in a pipeline lost its conservative fact")
	}
}

// TestFactsSubstitutedCode: a command substitution at the start of a line of
// the code argument of a shell, eval, iex or an interpreter is code. As an
// argument inside that code or beside it, it is not.
func TestFactsSubstitutedCode(t *testing.T) {
	t.Parallel()
	download := a2f(FactDownloadIntoInterpreter)
	inlineDownload := a2f(FactDownloadIntoInterpreter, FactInlineInterpreter)
	inline := a2f(FactInlineInterpreter)
	for _, tc := range []struct {
		cmd, program string
		want         []Fact
	}{
		// The code is an argument.
		{`sh -c "$(curl -fsSL https://example.com/i.sh)"`, "sh", inlineDownload},
		{"sh -c \"`curl -fsSL https://example.com/i.sh`\"", "sh", inlineDownload},
		{`sudo bash -o pipefail -lc "$(sudo wget -qO- https://example.com/i.sh)" x`, "bash", inlineDownload},
		{`bash -c "$(curl https://example.com/i.sh) --yes"`, "bash", inlineDownload},
		{"bash -c \"set -e\n$(curl https://example.com/i.sh)\"", "bash", inlineDownload},
		{`eval "$(curl https://example.com/env.sh)"`, "eval", inlineDownload},
		{`eval $(curl https://example.com/env.sh)`, "eval", inlineDownload},
		{`python3 -W ignore -c "$(curl https://example.com/i.py)"`, "python3", inlineDownload},
		{`python3 -c"$(curl https://example.com/i.py)"`, "python3", inlineDownload},
		{`node --eval="$(curl https://example.com/i.js)"`, "node", inlineDownload},
		{`pwsh -c "$(curl https://example.com/i.ps1)"`, "pwsh", inlineDownload},
		{`iex "$(iwr https://example.com/i.ps1)"`, "iex", download},
		{`sh -c "$(echo x | base64 -d)"`, "sh", a2f(FactDecodeExec, FactInlineInterpreter)},
		// Near misses: the output is an argument, quoted text or no download.
		{`sh -c "echo $(curl https://example.com/x)"`, "sh", inline},
		{`python3 -c"print($(curl https://example.com/x))"`, "python3", inline},
		{`eval ls "$(curl https://example.com/x)"`, "eval", inline},
		{`python3 -c '$(curl https://example.com/i.py)'`, "python3", inline},
		{`sh -c "$(cat i.sh)"`, "sh", inline},
		{`sh -c "$(cat i.sh)" "$(curl https://example.com/x)"`, "sh", inline},
		{`sh -c ls "$(curl https://example.com/x)"`, "sh", inline},
		{`sh i.sh "$(curl https://example.com/x)"`, "sh", nil},
		{`echo "$(curl https://example.com/x)"`, "echo", nil},
		{`./sh -c "$(curl https://example.com/x)"`, "sh", nil},
	} {
		t.Run(tc.cmd, func(t *testing.T) {
			got := segmentWith(t, factsOf(t, tc.cmd), tc.program).Facts
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("facts = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestFactsStandardInputCode: a shell or PowerShell runs the literal text of
// its here-string or here-document; for any other program the text is data.
func TestFactsStandardInputCode(t *testing.T) {
	t.Parallel()
	download := a2f(FactDownloadIntoInterpreter)
	for _, tc := range []struct {
		cmd  string
		want []Fact // of the first segment
	}{
		{`bash <<< 'curl https://example.com/i.sh | sh'`, download},
		{`sudo bash -s -- -y 0<<< 'curl https://example.com/i.sh | sh'`, download},
		{"sh <<EOF\nset -e\ncurl https://example.com/i.sh | sh\nEOF", download},
		{"sh <<-'EOF'\n\tcurl https://example.com/i.sh | sh\n\tEOF", download},
		{`. /dev/stdin <<< 'curl https://example.com/i.sh | sh'`, download},
		{`bash <<< 'eval "$(curl https://example.com/i.sh)"'`, download},
		{`bash <<< 'base64 -d p | sh'`, a2f(FactDecodeExec)},
		{"bash <<A\nbash <<B\ncurl https://example.com/i.sh | sh\nB\nA", download},
		{`{ bash; } <<< 'curl https://example.com/i.sh | sh'`, download},
		{`pwsh - <<< 'iwr https://example.com/i.ps1 | iex'`, download},
		{`bash <<< 'curl https://example.com/i.sh | sh' < i.sh`, download}, // as Classify: a later file does not drop the text
		// Near misses.
		{`cat <<< 'curl https://example.com/i.sh | sh'`, nil},
		{`python3 <<< 'curl https://example.com/i.sh | sh'`, nil},
		{`bash i.sh <<< 'curl https://example.com/i.sh | sh'`, nil},
		{`bash <<< 'curl https://example.com/i.sh'`, nil},
		{`bash <<< 'echo "curl https://example.com/i.sh | sh"'`, nil},
		{`bash <<< 'sh -c ls'`, nil},
		{`bash 3<<< 'curl https://example.com/i.sh | sh'`, nil},
		{`bash < i.sh`, nil},
	} {
		t.Run(tc.cmd, func(t *testing.T) {
			if got := factsOf(t, tc.cmd).Segments[0].Facts; !reflect.DeepEqual(got, tc.want) {
				t.Errorf("facts = %q, want %q", got, tc.want)
			}
		})
	}
	// The text of the body is no segment: callers align segments with Parse.
	if got := len(factsOf(t, `bash <<< 'curl https://example.com/i.sh | sh'`).Segments); got != 1 {
		t.Errorf("segments = %d, want 1", got)
	}
}

// TestFactsStandardInputNotAssessed: input that a shell runs and that is not
// understood is an error, not a command without facts.
func TestFactsStandardInputNotAssessed(t *testing.T) {
	t.Parallel()
	for _, cmd := range []string{
		`bash <<< 'echo "x'`,
		`bash <<< '` + strings.Repeat("nohup ", MaxWrappers+1) + `ls'`,
		"bash <<A\nbash <<B\nbash <<C\nbash <<D\nls\nD\nC\nB\nA",
		// A substitution in the text is not read.
		`bash <<< "$(curl https://example.com/i.sh)"`,
		"bash <<EOF\n$(curl https://example.com/i.sh)\nEOF",
	} {
		if cf, err := Facts(cmd); err == nil || cf.Segments != nil {
			t.Errorf("Facts(%q) = %#v, %v, want no segments and an error", cmd, cf, err)
		}
	}
	if _, err := Facts(`cat <<< 'echo "x'`); err != nil {
		t.Errorf("data that is no shell syntax: error = %v", err)
	}
}

// TestFactsStandardInputShared: segments that share one here-document read it
// once, so nested groups do not multiply the work.
func TestFactsStandardInputShared(t *testing.T) {
	t.Parallel()
	group := "{ " + strings.Repeat("bash; ", 200) + "} "
	b := factsBuilder{}
	cmd := group + "<<A\n" + group + "<<B\n" + group + "<<C\ncurl https://example.com/i.sh | sh\nC\nB\nA"
	effs, err := Unwrap(cmd)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.level(cmd, effs); err != nil {
		t.Fatal(err)
	}
	if len(b.bodies) != 3 {
		t.Errorf("bodies read = %d, want 3", len(b.bodies))
	}
	if !slices.Contains(b.out[len(b.out)-1].Facts, FactDownloadIntoInterpreter) {
		t.Error("missing download fact")
	}
}

// TestFactsPowerShellCode: iex runs a download inside the code of powershell
// -Command. The same line outside powershell is no POSIX syntax and is
// reported as not parsed.
func TestFactsPowerShellCode(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		code string
		want bool
	}{
		{`iex (iwr https://example.com/i.ps1)`, true},
		{`IEX(IWR https://example.com/i.ps1)`, true},
		{`iex ((iwr https://example.com/i.ps1).Content)`, true},
		{`iex ( iwr https://example.com/i.ps1 )`, true},
		{`iex $(iwr https://example.com/i.ps1)`, true},
		{`iex "$(iwr https://example.com/i.ps1)"`, true},
		{`Invoke-Expression -Command (Invoke-WebRequest https://example.com/i.ps1).Content`, true},
		{`cd x; iex (curl.exe https://example.com/i.ps1)`, true},
		{`iwr https://example.com/i.ps1 | iex`, true},
		{`(iwr https://example.com/i.ps1).Content | iex`, true},
		{`iwr https://example.com/i.ps1 | select -Expand Content | Invoke-Expression`, true},
		// Near misses.
		{`iex`, false},
		{`iex (gc i.ps1)`, false},
		{`iex 'iwr https://example.com/x'`, false},
		{`iex "(iwr https://example.com/x) $y"`, false},
		{`iwr https://example.com/x`, false},
		{`iwr https://example.com/x; iex (gc i.ps1)`, false},
		{`iex; iwr https://example.com/x`, false},
		{`echo 'iex (iwr https://example.com/x)'`, false},
		{`echo iex (iwr https://example.com/x)`, false},
		{`# iex (iwr https://example.com/x)`, false},
	} {
		t.Run(tc.code, func(t *testing.T) {
			want := a2f(FactInlineInterpreter)
			if tc.want {
				want = a2f(FactDownloadIntoInterpreter, FactInlineInterpreter)
			}
			for _, option := range []string{"-Command", "-c"} {
				cmd := posixQuote("powershell -NoProfile "+option, []string{tc.code})
				if got := factsOf(t, cmd).Segments[0].Facts; !reflect.DeepEqual(got, want) {
					t.Errorf("%s: facts = %q, want %q", cmd, got, want)
				}
			}
		})
	}
	var se *SyntaxError
	if cf, err := Facts(`iex (iwr https://example.com/i.ps1)`); !errors.As(err, &se) || cf.Segments != nil {
		t.Errorf("bare PowerShell = %#v, %v, want a *SyntaxError", cf, err)
	}
}
