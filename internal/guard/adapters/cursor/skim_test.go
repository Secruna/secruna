// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cursor

import (
	"bytes"
	"errors"
	"io"
	"runtime"
	"strings"
	"testing"
	"testing/iotest"
)

// repeatReader yields pattern repeatedly until n bytes have been read, without allocating.
type repeatReader struct {
	pattern string
	n, off  int
}

func (r *repeatReader) Read(p []byte) (int, error) {
	if r.n == 0 {
		return 0, io.EOF
	}
	k := 0
	for k < len(p) && r.n > 0 {
		c := copy(p[k:min(len(p), k+r.n)], r.pattern[r.off:])
		k, r.n, r.off = k+c, r.n-c, (r.off+c)%len(r.pattern)
	}
	return k, nil
}

// countingReader counts the bytes read through it.
type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

const readFileHead = `{"conversation_id":"c0nv-1","generation_id":"gen-1","model":"m","cursor_version":"3.21.18",` +
	`"workspace_roots":["/home/alice/src/acme-app"],"user_email":null,"transcript_path":null,` +
	`"hook_event_name":"beforeReadFile","file_path":"/home/alice/src/acme-app/a.ts","content":"`

// TestSkimContentNotBuffered: a beforeReadFile payload with 2 MiB of content, escapes
// included, is read to its end with less than 1 MiB of heap allocated in total, so content is
// never buffered (guard-runtime §2.2 step 2; acceptance criterion 3). The total allocation
// bounds the peak heap increase from above.
//
//nolint:paralleltest // allocation is measured process-wide; a parallel test would add its own
func TestSkimContentNotBuffered(t *testing.T) {
	const size = 2 << 20
	tail := `","attachments":[{"type":"file","file_path":"/home/alice/src/acme-app/b.ts"}]}`
	in := &countingReader{r: io.MultiReader(strings.NewReader(readFileHead),
		&repeatReader{pattern: `abc\"def\\ghié `, n: size}, strings.NewReader(tail))}

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	p, err := Decode(EventBeforeReadFile, in)
	runtime.ReadMemStats(&after)

	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if want := len(readFileHead) + size + len(tail); in.n != want {
		t.Fatalf("read %d bytes, want the whole payload of %d", in.n, want)
	}
	allocated := after.TotalAlloc - before.TotalAlloc
	t.Logf("payload %d bytes, allocated %d bytes", in.n, allocated)
	if allocated >= 1<<20 {
		t.Errorf("allocated %d bytes for a %d-byte payload, want < 1 MiB", allocated, in.n)
	}
	if bytes.Contains(p.doc, []byte("abc")) {
		t.Error("content reached the document")
	}
	a, err := p.Action(testEnv())
	if err != nil {
		t.Fatalf("Action: %v", err)
	}
	if len(a.Paths) != 2 || a.Paths[1].Source != "attachment" {
		t.Errorf("paths %+v, want the file and its attachment", a.Paths)
	}
}

// TestDecodeReadsOnlyAllowListed: of every event, members outside the allow-list of §4.2
// (user_email, model, model_id, model_params, transcript_path, content, tool_output,
// attachments[].type) never reach the document, and their type does not matter, because they
// are not read.
func TestDecodeReadsOnlyAllowListed(t *testing.T) {
	t.Parallel()

	const marker = "MARKER-not-read"
	ignored := `"user_email":{"x":"` + marker + `"},"model":7,"model_id":["` + marker + `"],"model_params":"` + marker +
		`","transcript_path":{"p":"` + marker + `"},"agent_message":"` + marker + `",`
	base := `"conversation_id":"c","generation_id":"g","cursor_version":"3.21.18","workspace_roots":["/home/alice/src/acme-app"],` +
		`"cwd":"/home/alice/src/acme-app",`
	tests := map[string]string{
		EventPreToolUse:         `"tool_name":"Shell","tool_input":{"command":"ls"},"tool_use_id":"t"`,
		EventBeforeShell:        `"command":"ls","sandbox":false`,
		EventBeforeMCP:          `"tool_name":"t","tool_input":"{\"q\":1}","mcp_server_name":"s","url":"https://mcp.example.com/"`,
		EventBeforeReadFile:     `"file_path":"/home/alice/src/acme-app/a.ts","content":"` + marker + `","attachments":[{"type":"` + marker + `","file_path":"/home/alice/src/acme-app/b.ts"}]`,
		EventPostToolUse:        `"tool_name":"Shell","tool_input":{"command":"ls"},"tool_use_id":"t","duration":5,"tool_output":"` + marker + `"`,
		EventPostToolUseFailure: `"tool_name":"Shell","tool_input":{"command":"ls"},"tool_use_id":"t","failure_type":"timeout","error_message":"` + marker + `"`,
		EventSessionStart:       `"session_id":"s","is_background_agent":false,"composer_mode":"agent"`,
	}
	for event, members := range tests {
		stdin := "{" + ignored + base + `"hook_event_name":"` + event + `",` + members + "}"
		p, err := Decode(event, strings.NewReader(stdin))
		if err != nil {
			t.Errorf("%s: Decode: %v", event, err)
			continue
		}
		if bytes.Contains(p.doc, []byte(marker)) || strings.Contains(p.ComposerMode+p.SessionID+p.CWD, marker) {
			t.Errorf("%s: an ignored member reached the payload: %s", event, p.doc)
		}
	}
}

// TestSkimRefuses: a beforeReadFile payload that is not one well-formed JSON object, repeats
// a kept member, nests a skipped member too deep or carries kept members larger than the cap
// is refused with ErrPayload, and the error does not echo the input.
func TestSkimRefuses(t *testing.T) {
	t.Parallel()

	head := `{"hook_event_name":"beforeReadFile","workspace_roots":["/w"],`
	tests := map[string]string{
		"empty":                ``,
		"array":                `[1]`,
		"truncated content":    head + `"file_path":"/w/a","content":"abc`,
		"truncated object":     head + `"file_path":"/w/a"`,
		"trailing data":        head + `"file_path":"/w/a"} {}`,
		"duplicate file_path":  head + `"file_path":"/w/a","file_path":"/w/b"}`,
		"control character":    head + `"file_path":"/w/a","content":"a` + "\x01" + `b"}`,
		"bad literal":          head + `"file_path":"/w/a","content":nope}`,
		"missing colon":        head + `"file_path" "/w/a"}`,
		"missing comma":        head + `"file_path":"/w/a" "content":""}`,
		"deep skipped member":  head + `"file_path":"/w/a","content":` + strings.Repeat("[", 10000) + strings.Repeat("]", 10000) + `}`,
		"oversized kept":       head + `"file_path":"/w/a","attachments":[` + strings.Repeat(`{"file_path":"/w/`+strings.Repeat("x", 1000)+`"},`, 1200) + `{}]}`,
		"no file_path":         head + `"content":"x"}`,
		"attachment not path":  head + `"file_path":"/w/a","attachments":[{"file_path":3}]}`,
		"other event name":     `{"hook_event_name":"beforeShellExecution","file_path":"/w/a"}`,
		"unescaped quote key":  `{"file_"path":"/w/a"}`,
		"bad escape in string": head + `"file_path":"/w/a","content":"\q"}`,
	}
	for name, stdin := range tests {
		_, err := Decode(EventBeforeReadFile, strings.NewReader(stdin))
		if !errors.Is(err, ErrPayload) {
			t.Errorf("%s: error %v, want ErrPayload", name, err)
		}
		if err != nil && strings.Contains(err.Error(), "/w/") {
			t.Errorf("%s: the error echoes the input: %v", name, err)
		}
	}
}

// TestSkimAcrossBuffers: a skipped string gives the same result wherever its escapes, its end or
// a forbidden control character fall relative to the read buffer, and however the input is cut.
func TestSkimAcrossBuffers(t *testing.T) {
	t.Parallel()

	head := `{"workspace_roots":["/w"],"content":"`
	for n := 4080 - len(head); n < 4112-len(head); n++ {
		fill := strings.Repeat("x", n)
		for _, tt := range []struct {
			tail string
			ok   bool
		}{
			{`","file_path":"/w/a"}`, true},
			{`\"\\","file_path":"/w/a"}`, true},
			{`é` + strings.Repeat("y", 5000) + `\n","file_path":"/w/a"}`, true},
			{"\n" + `","file_path":"/w/a"}`, false},
			{`\q","file_path":"/w/a"}`, false},
			{`\`, false},
			{``, false},
		} {
			stdin := head + fill + tt.tail
			for name, r := range map[string]io.Reader{"whole": strings.NewReader(stdin), "byte by byte": iotest.OneByteReader(strings.NewReader(stdin))} {
				p, err := Decode(EventBeforeReadFile, r)
				if (err == nil) != tt.ok || (tt.ok && !bytes.Contains(p.doc, []byte(`"/w/a"`))) {
					t.Fatalf("%d bytes then %.12q, %s: error %v, want success %v", n, tt.tail, name, err, tt.ok)
				}
			}
		}
	}
}
