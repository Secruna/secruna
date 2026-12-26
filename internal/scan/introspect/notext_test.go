// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package introspect

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"unicode"
)

// Marker phrases that the fixture places in every text a server controls outside the
// recorded members, and in a configured header value.
const (
	markerDescription  = "MARKER-0451 tool description text"
	markerSchema       = "MARKER-0452 schema description text"
	markerTitle        = "MARKER-0453 tool title text"
	markerAnnotation   = "MARKER-0454 annotation title text"
	markerInstructions = "MARKER-0455 server instructions text"
	markerExtra        = "MARKER-0456 unknown member text"
	markerError        = "MARKER-0457 error message text"
	markerHeader       = "MARKER-0458-header-value"
	markerEnv          = "MARKER-0459-environment-value"
)

// outputs returns every form in which a result can leave the package: its JSON, its printed
// Go value under every verb that prints a struct (%s and %q print the []byte members of the
// in-memory texts as text), and the listing line and diagnostics of each server.
func outputs(t *testing.T, res Result) string {
	t.Helper()

	encoded, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	b.Write(encoded)
	b.WriteString("\n")
	verbs := []string{"%v\n", "%+v\n", "%#v\n", "%s\n", "%q\n"}
	for _, verb := range verbs {
		fmt.Fprintf(&b, verb, res)
	}
	for _, s := range res.Servers {
		fmt.Fprintf(&b, "%s\n", s.Listing())
		for _, verb := range verbs {
			fmt.Fprintf(&b, verb, s)
			fmt.Fprintf(&b, verb, &s)
		}
	}
	for _, d := range res.Diagnostics {
		fmt.Fprintf(&b, "%+v\n", d)
	}

	return b.String()
}

func assertNoMarker(t *testing.T, res Result) {
	t.Helper()

	out := outputs(t, res)
	if !strings.Contains(out, `"servers"`) {
		t.Fatalf("the output is not the encoded result: %s", out)
	}
	for _, marker := range []string{"MARKER", "resolved-token"} {
		if i := strings.Index(out, marker); i >= 0 {
			t.Errorf("the output contains %q: …%s…", marker, out[max(0, i-80):min(len(out), i+80)])
		}
	}
}

func markedTool(name string) string {
	return `{"name":` + strconv.Quote(name) + `,"title":"` + markerTitle + `","description":"` + markerDescription + `"` +
		`,"inputSchema":{"type":"object","properties":{"q":{"type":"string","description":"` + markerSchema + `"}}}` +
		`,"annotations":{"readOnlyHint":true,"title":"` + markerAnnotation + `","note":"` + markerExtra + `"},"x-extra":"` + markerExtra + `"}`
}

func markedHeaders() (map[string]string, func(string) (string, bool)) {
	headers := map[string]string{"Authorization": "Bearer " + markerHeader, "X-Api-Key": "${API_KEY}", "X-Unset": markerHeader + "${UNSET}"}
	env := func(name string) (string, bool) { return markerEnv, name == "API_KEY" }

	return headers, env
}

// TestNoDescriptionTextOrHeaderValueInOutput: no description, title, schema description,
// annotation text, instruction text, unknown member or configured header value reaches any
// output of a successful introspection, with or without --introspect-with-config-headers and
// for every definition scope. The texts are kept in memory only.
func TestNoDescriptionTextOrHeaderValueInOutput(t *testing.T) {
	t.Parallel()

	for _, modern := range []bool{true, false} {
		for _, withHeaders := range []bool{false, true} {
			for _, scope := range []string{"user", "project"} {
				t.Run(fmt.Sprintf("modern=%t headers=%t scope=%s", modern, withHeaders, scope), func(t *testing.T) {
					t.Parallel()

					f := &fixture{modern: modern, pages: [][]string{{markedTool("search")}, {markedTool("fetch"), markedTool("fetch")}}}
					f.intercept = func(w http.ResponseWriter, _ *http.Request, m rpcMsg) bool {
						switch m.Method {
						case "server/discover":
							if !modern {
								return false
							}
							rpcResult(w, m.ID, `{"supportedVersions":["2026-07-28"],"capabilities":{},"instructions":"`+markerInstructions+
								`","_meta":{"io.modelcontextprotocol/serverInfo":{"name":"fixture","version":"1.2.3","title":"`+markerExtra+`"}}}`)
						case "initialize":
							rpcResult(w, m.ID, `{"protocolVersion":"2025-06-18","capabilities":{},"instructions":"`+markerInstructions+
								`","serverInfo":{"name":"fixture","version":"1.2.3","title":"`+markerExtra+`"}}`)
						default:
							return false
						}

						return true
					}
					headers, env := markedHeaders()
					target := remote(headers)
					target.Scope = scope
					res, got := run(t, f, Options{Servers: []Target{target}, WithConfigHeaders: withHeaders, Env: env})

					if got.Status != StatusIntrospected || len(got.Tools) != 3 || got.SurfaceHash == "" {
						t.Fatalf("server = %+v", got)
					}
					wantLength := len(markerDescription) + len(markerSchema)
					if got.Tools[0].DescriptionLength == nil || *got.Tools[0].DescriptionLength != wantLength || got.InstructionsLength != len(markerInstructions) {
						t.Errorf("description_length = %v, instructions_length = %d", got.Tools[0].DescriptionLength, got.InstructionsLength)
					}
					texts := got.Texts()
					if len(texts) != 3 || texts[0].Description == nil || *texts[0].Description != markerDescription ||
						texts[0].Instructions == nil || *texts[0].Instructions != markerInstructions {
						t.Errorf("the texts are not kept in memory: %+v", texts)
					}
					sent := false
					for _, r := range f.requests() {
						sent = sent || r.Header.Get("Authorization") == "Bearer "+markerHeader
					}
					if sent != withHeaders {
						t.Errorf("configured header sent = %t, want %t", sent, withHeaders)
					}
					assertNoMarker(t, res)
				})
			}
		}
	}
}

// TestNoServerTextInFailureOutput: when the introspection fails, nothing the server said
// (error message, body, header, redirect target, tool content) reaches any output, and
// neither does the configured header value or the URL.
func TestNoServerTextInFailureOutput(t *testing.T) {
	t.Parallel()

	cases := map[string]func(w http.ResponseWriter, m rpcMsg){
		"json-rpc error": func(w http.ResponseWriter, m rpcMsg) { rpcError(w, m.ID, -32000, markerError) },
		"http 500": func(w http.ResponseWriter, _ rpcMsg) {
			http.Error(w, markerError, http.StatusInternalServerError)
		},
		"unauthorized": func(w http.ResponseWriter, _ rpcMsg) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+markerError+`"`)
			http.Error(w, markerError, http.StatusUnauthorized)
		},
		"redirect": func(w http.ResponseWriter, _ rpcMsg) {
			w.Header().Set("Location", "https://other.example.net/"+markerError)
			w.WriteHeader(http.StatusTemporaryRedirect)
		},
		"not json": func(w http.ResponseWriter, _ rpcMsg) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, markerError)
		},
		"invalid tool": func(w http.ResponseWriter, m rpcMsg) {
			rpcResult(w, m.ID, `{"tools":[`+markedTool("a")+`,"`+markerDescription+`"]}`)
		},
		"invalid cursor": func(w http.ResponseWriter, m rpcMsg) {
			rpcResult(w, m.ID, `{"tools":[`+markedTool("a")+`],"nextCursor":{"`+markerError+`":1}}`)
		},
		"oversized": func(w http.ResponseWriter, m rpcMsg) {
			rpcResult(w, m.ID, `{"tools":[{"name":"a","description":"`+markerDescription+strings.Repeat("x", 9<<20)+`"}]}`)
		},
	}
	for name, answer := range cases {
		for _, hitOn := range []string{"server/discover", "tools/list"} {
			t.Run(name+" on "+hitOn, func(t *testing.T) {
				t.Parallel()

				f := &fixture{modern: hitOn == "tools/list", pages: [][]string{{markedTool("a")}}}
				f.intercept = func(w http.ResponseWriter, r *http.Request, m rpcMsg) bool {
					if r.Method != http.MethodPost || m.Method == "notifications/initialized" || (hitOn == "tools/list") != (m.Method == "tools/list") {
						return false
					}
					answer(w, m)

					return true
				}
				headers, env := markedHeaders()
				target := remote(headers)
				target.URL = fixtureURL + "?api_key=" + markerHeader
				res, got := run(t, f, Options{Servers: []Target{target}, WithConfigHeaders: true, Env: env})

				if got.Status != StatusFailed || got.SurfaceHash != "" || len(got.Tools) != 0 || len(got.Texts()) != 0 {
					t.Errorf("server = %+v", got)
				}
				if len(res.Diagnostics) == 0 {
					t.Error("a failed introspection has no diagnostic")
				}
				assertNoMarker(t, res)
			})
		}
	}
}

// TestClipEscapesInvisibleCharacters: clip escapes control, format and space characters and
// the invisible characters that unicode.IsPrint accepts, and keeps visible text.
func TestClipEscapesInvisibleCharacters(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"search": "search",
		"caf\u00e9 \u00fcn\u00efcode \u691c\u7d22": "caf\u00e9 \u00fcn\u00efcode \u691c\u7d22",
		"search\u3164":       `search\u{3164}`,
		"a\u115fb\u1160c":    `a\u{115F}b\u{1160}c`,
		"x\ufe0fy\ufe00":     `x\u{FE0F}y\u{FE00}`,
		"x\U000E0100":        `x\u{E0100}`,
		"\u2800blank":        `\u{2800}blank`,
		"a\u034fb":           `a\u{34F}b`,
		"a\u17b4\u17b5b":     `a\u{17B4}\u{17B5}b`,
		"a\uffa0b":           `a\u{FFA0}b`,
		"a\U0001D159b":       `a\u{1D159}b`,
		"a\U00013441b":       `a\u{13441}b`,
		"a\U00013442b":       `a\u{13442}b`,
		"a\U00016FE4b":       `a\u{16FE4}b`,
		"a\u00a0b\u3000c":    `a\u{A0}b\u{3000}c`,
		"a\u200bb\u202e\x1b": `a\u{200B}b\u{202E}\u{1B}`,
	}
	for in, want := range cases {
		if got := clip(in); got != want {
			t.Errorf("clip(%q) = %q, want %q", in, got, want)
		}
	}

	// Every character Unicode lists as ignorable by default is escaped, also after a
	// toolchain update that brings newer tables.
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if !unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector, unicode.Cf) {
			continue
		}
		if got, want := clip(string(r)), fmt.Sprintf(`\u{%X}`, r); got != want {
			t.Errorf("clip(%U) = %q, want %q", r, got, want)
		}
	}
}

// TestRecordedTextIsBounded: the strings a server or a configuration file controls among the
// recorded members (server name from the configuration, server name and version, tool names)
// are clipped and their invisible characters escaped.
func TestRecordedTextIsBounded(t *testing.T) {
	t.Parallel()

	long := strings.Repeat("n", 500)
	f := &fixture{modern: true, pages: [][]string{{`{"name":"` + long + `"}`, `{"name":"a\u200bb\u001b[31m"}`, `{"name":"search\u3164"}`, `{"name":"search\u3164"}`}}}
	f.intercept = func(w http.ResponseWriter, _ *http.Request, m rpcMsg) bool {
		if m.Method != "server/discover" {
			return false
		}
		rpcResult(w, m.ID, `{"supportedVersions":["2026-07-28"],"capabilities":{},"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"`+
			long+`","version":"1\u202e0"}}}`)

		return true
	}
	target := remote(nil)
	target.Name = "docs\u202e\x1b[31m" + long
	res, got := run(t, f, Options{Servers: []Target{target}})

	if got.Status != StatusIntrospected || len(got.Tools) != 4 {
		t.Fatalf("server = %+v", got)
	}
	if len(got.ServerName) != maxRecordedText || got.ServerVersion != `1\u{202E}0` {
		t.Errorf("server name of %d bytes, version %q", len(got.ServerName), got.ServerVersion)
	}
	if got.Tools[0].Name != `a\u{200B}b\u{1B}[31m` || len(got.Tools[1].Name) != maxRecordedText || got.Tools[2].Name != `search\u{3164}` {
		t.Errorf("tool names %q, %q and one of %d bytes", got.Tools[0].Name, got.Tools[2].Name, len(got.Tools[1].Name))
	}
	if !strings.HasPrefix(got.Name, `docs\u{202E}\u{1B}[31mnnn`) || len(got.Name) != maxRecordedText {
		t.Errorf("configured server name %q of %d bytes", got.Name, len(got.Name))
	}
	if len(res.Diagnostics) != 1 { // the duplicate tool name
		t.Errorf("diagnostics = %+v", res.Diagnostics)
	}
	for _, d := range res.Diagnostics {
		if d.Server != got.Name {
			t.Errorf("diagnostic server %q, want the recorded name", d.Server)
		}
	}
}
