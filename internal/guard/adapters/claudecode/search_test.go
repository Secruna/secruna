// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package claudecode

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/action"
)

func TestWebSearchMapping(t *testing.T) {
	t.Parallel()
	for _, event := range []string{EventPreToolUse, EventPostToolUse, EventPostToolUseFailure} {
		for _, tc := range []struct {
			name, input, query string
			hosts              []string
		}{
			{"query", `{"query":"acme docs"}`, "acme docs", nil},
			{"URL query is not a destination", `{"query":"https://example.com/docs","allowed_domains":[]}`, "https://example.com/docs", nil},
			{"domains", `{"query":"acme docs","allowed_domains":["EXAMPLE.COM.","docs.example.com"],"url":"https://ignored.test"}`, "acme docs", []string{"example.com", "docs.example.com"}},
		} {
			t.Run(event+"/"+tc.name, func(t *testing.T) {
				p, err := Decode(event, []byte(`{"cwd":"/work/acme","tool_name":"WebSearch","tool_input":`+tc.input+`}`), Options{})
				if err != nil {
					t.Fatal(err)
				}
				a, err := p.Action(testEnv(p.CWD))
				if err != nil {
					t.Fatal(err)
				}
				if a.Kind != "net_fetch" || a.Fetch == nil {
					t.Fatalf("kind %q, fetch %+v; want net_fetch", a.Kind, a.Fetch)
				}
				if a.Fetch.URL != "search:" || a.Fetch.Query != tc.query || a.Fetch.Method != "" {
					t.Errorf("fetch %+v; want search URL, original query and no method", a.Fetch)
				}
				var hosts []string
				for _, h := range a.Hosts {
					hosts = append(hosts, h.Host)
					if h.Source != "tool" || h.Scheme != "" || h.Port != 0 {
						t.Errorf("unexpected host metadata: %+v", h)
					}
				}
				if !reflect.DeepEqual(hosts, tc.hosts) {
					t.Errorf("hosts %v, want %v", hosts, tc.hosts)
				}
				if err := action.Validate(a); err != nil {
					t.Fatal(err)
				}
				hash, err := action.InputSHA256([]byte(tc.input))
				if err != nil || hash != a.InputSHA256 {
					t.Errorf("input hash %q, want %q (%v)", a.InputSHA256, hash, err)
				}
				fp, err := action.Fingerprint(a)
				if err != nil || fp != a.Fingerprint {
					t.Errorf("fingerprint %q, want %q (%v)", a.Fingerprint, fp, err)
				}
			})
		}
	}
}

func TestWebSearchFailsClosed(t *testing.T) {
	t.Parallel()
	inputs := []string{`{}`, `{"query":null}`, `{"query":42}`, `{"query":""}`, `{"query":"` + strings.Repeat("x", 2049) + `"}`}
	for _, domains := range []string{`null`, `42`, `"example.com"`, `[null]`, `[42]`, `[""]`, `["https://example.com"]`, `["example.com/path"]`, `["example.com:443"]`, `["alice@example.com"]`, `["example.com?q=x"]`, `["example.com#x"]`} {
		inputs = append(inputs, `{"query":"acme","allowed_domains":`+domains+`}`)
	}
	domains, err := json.Marshal(strings.Split(strings.Repeat("example.com ", 65), " ")[:65])
	if err != nil {
		t.Fatal(err)
	}
	inputs = append(inputs, `{"query":"acme","allowed_domains":`+string(domains)+`}`)
	for i, input := range inputs {
		p, err := Decode(EventPreToolUse, []byte(`{"cwd":"/work/acme","tool_name":"WebSearch","tool_input":`+input+`}`), Options{})
		if err != nil {
			t.Fatal(err)
		}
		a, err := p.Action(testEnv(p.CWD))
		if err == nil || a.Kind != "" {
			t.Errorf("case %d: kind %q, error %v; want no Action and error", i, a.Kind, err)
		}
	}
}
