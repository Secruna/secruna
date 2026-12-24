// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"bytes"
	"context"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/secruna/secruna/internal/cli"
)

func TestRealHelpDiscovery(t *testing.T) {
	doc, err := os.ReadFile("../../../PRIVACY.md")
	if err != nil {
		t.Fatal(err)
	}
	rows, err := parsePrivacy(string(doc))
	if err != nil {
		t.Fatal(err)
	}
	var visited []string
	d := driver{out: io.Discard, traceCommand: func(ctx context.Context, inv invocation, _ string) (string, error) {
		var out, errOut bytes.Buffer
		code := cli.Run(ctx, inv.args, &out, &errOut, cli.Build{Version: "0.0.0-test", Commit: "unknown", Date: "unknown"})
		t.Logf("secruna %s (exit %d)\n%s%s", strings.Join(inv.args, " "), code, &out, &errOut)
		if code != inv.code {
			t.Fatalf("exit %d, want %d", code, inv.code)
		}
		name := strings.Join(inv.args[:len(inv.args)-1], " ")
		if name == "" {
			name = "--help"
		}
		if _, err := cases(name); err != nil {
			t.Fatal(err)
		}
		visited = append(visited, name)
		return out.String() + errOut.String(), nil
	}}
	if err := d.discover(context.Background(), rows, nil, 0); err != nil {
		t.Fatal(err)
	}
	if len(visited) < 2 {
		t.Fatal("root help children were not visited")
	}
	for _, name := range slices.Clone(visited) {
		t.Run("missing "+name, func(t *testing.T) {
			missing := maps.Clone(rows)
			delete(missing, name)
			err := d.discover(context.Background(), missing, nil, 0)
			if err == nil || !strings.Contains(err.Error(), "command not documented: "+name) {
				t.Fatalf("missing row accepted: %v", err)
			}
		})
	}
}

// The proxy's record is bounded: a flood of requests ends in one marker that no
// privacy row can allow, and so does a request that is not a CONNECT. Every
// request is refused.
func TestProxyRecorder(t *testing.T) {
	t.Parallel()
	const documented = "example.com:443"
	for _, tc := range []struct {
		name, method string
		requests     int
		last         string
		recorded     int
		want         string
	}{
		{"one", http.MethodConnect, 1, documented, 1, ""},
		{"at the limit", http.MethodConnect, 32, documented, 32, ""},
		{"over the limit", http.MethodConnect, 33, "recording limit", 33, "undocumented proxy host"},
		{"flood", http.MethodConnect, 1000, "recording limit", 33, "undocumented proxy host"},
		{"not a CONNECT", http.MethodGet, 1, "invalid request", 1, "undocumented proxy host"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var rec recorder
			var wg sync.WaitGroup
			for range tc.requests {
				wg.Go(func() {
					w := httptest.NewRecorder()
					rec.ServeHTTP(w, &http.Request{Method: tc.method, Host: documented})
					if w.Code != http.StatusBadGateway {
						t.Errorf("status %d, want %d", w.Code, http.StatusBadGateway)
					}
				})
			}
			wg.Wait()
			hosts := rec.hosts()
			if len(hosts) != tc.recorded || hosts[len(hosts)-1] != tc.last {
				t.Fatalf("recorded %d hosts %q, want %d ending in %q", len(hosts), hosts, tc.recorded, tc.last)
			}
			err := checkHosts(hosts, []string{"example.com"})
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

// No sockets, real clock or child processes: inject only the proxy transport
// and trace execution; feed's refusal, host check and log remain under test.
func TestFeedDriver(t *testing.T) {
	for _, tc := range []struct {
		name     string
		hosts    []string
		output   string
		traceErr error
		want     string
	}{
		{"documented", []string{"example.com:443"}, "update refused", nil, ""},
		{"undocumented", []string{"other.test:443"}, "update refused", nil, "undocumented proxy host"},
		{"empty", nil, "update refused", nil, "proxy recorded no hosts"},
		{"no refusal", []string{"example.com:443"}, "", nil, "did not report proxy refusal"},
		{"trace failure", []string{"example.com:443"}, "update refused", errors.New("trace failed"), "trace failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			traced, closed := false, false
			d := driver{
				out: &out,
				startProxy: func(context.Context) (recordingProxy, error) {
					return recordingProxy{address: "127.0.0.1:1234", hosts: func() []string { return tc.hosts }, close: func() { closed = true }}, nil
				},
				traceCommand: func(_ context.Context, inv invocation, proxy string) (string, error) {
					if strings.Join(inv.args, " ") != "feed update" || inv.code != 1 || proxy != "127.0.0.1:1234" {
						t.Fatal("incorrect proxy invocation")
					}
					traced = true
					return tc.output, tc.traceErr
				},
			}
			err := d.feed(context.Background(), invocation{args: []string{"feed", "update"}, code: 1}, []string{"example.com"})
			if !traced || !closed {
				t.Fatal("feed did not execute trace and close proxy")
			}
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				if out.String() != "secruna feed update: recorded hosts example.com:443 (documented)\n" {
					t.Fatal("missing recorded hosts")
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %s", err, tc.want)
			}
		})
	}
}
