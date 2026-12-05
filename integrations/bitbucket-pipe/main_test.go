// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/secrets"
)

type recorder struct {
	requests []*http.Request
	bodies   [][]byte
	status   int
}

func (r *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	b, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	r.requests = append(r.requests, req)
	r.bodies = append(r.bodies, b)
	return &http.Response{StatusCode: r.status, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header), Request: req}, nil
}

func sample(n int) schema.Result {
	r := schema.Result{Schema: "secruna.scan/v1", Run: json.RawMessage(`{"complete":true,"exit_code":1}`), Findings: []schema.Finding{}}
	for i := 0; i < n; i++ {
		r.Findings = append(r.Findings, schema.Finding{RuleID: "SCN-701", Severity: "high", Title: "Hook", Location: schema.Location{Path: ".claude/settings.json", StartLine: 1}})
	}
	return r
}

func TestReport(t *testing.T) {
	for _, n := range []int{0, 2, 1200} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			r := sample(n)
			rec := &recorder{status: 200}
			client := &http.Client{Transport: rec}
			if err := publish(t.Context(), client, "acme", "repo", strings.Repeat("a", 40), r, 1); err != nil {
				t.Fatal(err)
			}
			var report map[string]any
			if err := json.Unmarshal(rec.bodies[0], &report); err != nil {
				t.Fatal(err)
			}
			if report["report_type"] != "SECURITY" || report["result"] != "FAILED" {
				t.Fatal(report)
			}
			count := 0
			for i, req := range rec.requests {
				if req.URL.Host != "api.bitbucket.org" || req.URL.Scheme != "http" || req.Header.Get("Authorization") != "" {
					t.Fatal("wrong authority or credential")
				}
				if i == 0 {
					if req.Method != "PUT" {
						t.Fatal(req.Method)
					}
					continue
				}
				var batch []map[string]any
				if err := json.Unmarshal(rec.bodies[i], &batch); err != nil {
					t.Fatal(err)
				}
				if req.Method != "POST" || len(batch) > 100 {
					t.Fatal("invalid batch")
				}
				count += len(batch)
			}
			if count != min(n, 1000) {
				t.Fatalf("annotations: %d", count)
			}
			if n > 1000 && !strings.Contains(fmt.Sprint(report["details"]), "1000 of 1200") {
				t.Fatal("missing truncation note")
			}
		})
	}
}

func TestRedactionCorpus(t *testing.T) {
	f, err := os.Open("../../testdata/conformance/secrets.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	scanner := bufio.NewScanner(f)
	count := 0
	for scanner.Scan() {
		var row struct {
			Parts []string `json:"parts"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &row); err != nil {
			t.Fatal(err)
		}
		raw := strings.Join(row.Parts, "")
		matches := secrets.Detect(raw, "")
		if len(matches) == 0 {
			continue
		}
		count++
		r := sample(1)
		r.Findings[0].Title = raw
		r.Findings[0].Message = raw
		r.Findings[0].Location.Path = raw
		rec := &recorder{status: 200}
		if err := publish(t.Context(), &http.Client{Transport: rec}, "acme", "repo", strings.Repeat("a", 40), r, 1); err != nil {
			t.Fatal(err)
		}
		var annotations []struct {
			Summary string `json:"summary"`
			Path    string `json:"path"`
		}
		if err := json.Unmarshal(rec.bodies[1], &annotations); err != nil {
			t.Fatal(err)
		}
		for _, m := range matches {
			secret := raw[m.Start:m.End]
			if strings.Contains(annotations[0].Summary, secret) || strings.Contains(annotations[0].Path, secret) {
				t.Fatal("corpus secret survived")
			}
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	if count < 10 {
		t.Fatal("corpus not exercised")
	}
	t.Logf("redaction corpus: %d positive vectors", count)
}

// TestAnnotationSeverity keeps every scanner severity distinct where Code Insights allows it.
func TestAnnotationSeverity(t *testing.T) {
	r := sample(0)
	in := []string{"critical", "high", "medium", "low", "info", "unknown"}
	for _, s := range in {
		r.Findings = append(r.Findings, schema.Finding{RuleID: "SCN-701", Severity: s, Title: "Hook"})
	}
	rec := &recorder{status: 200}
	if err := publish(t.Context(), &http.Client{Transport: rec}, "acme", "repo", strings.Repeat("a", 40), r, 1); err != nil {
		t.Fatal(err)
	}
	var batch []struct {
		Severity string `json:"severity"`
	}
	if err := json.Unmarshal(rec.bodies[1], &batch); err != nil {
		t.Fatal(err)
	}
	want := []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "LOW", "HIGH"}
	for i := range want {
		if batch[i].Severity != want[i] {
			t.Errorf("%s: severity %s, want %s", in[i], batch[i].Severity, want[i])
		}
	}
}

// TestRedactionAtTruncation puts each corpus secret across the 450-byte summary limit: a reporter
// that cut before redacting would leave a secret prefix that the detector no longer matches.
func TestRedactionAtTruncation(t *testing.T) {
	data, err := os.ReadFile("../../testdata/conformance/secrets.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var row struct {
			Parts []string `json:"parts"`
		}
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			t.Fatal(err)
		}
		raw := strings.Join(row.Parts, "")
		for _, m := range secrets.Detect(raw, "") {
			secret := raw[m.Start:m.End]
			if len(secret) < 16 {
				continue
			}
			// Summary is "SCN-701: " + title; place the middle of the secret at byte 450.
			lead := "SCN-701: "
			pad := 450 - len(lead) - m.Start - len(secret)/2
			if pad < 0 {
				continue
			}
			count++
			r := sample(1)
			// Spaces keep the secret's own word boundary, as in a real message.
			r.Findings[0].Title = strings.Repeat(" ", pad) + raw
			rec := &recorder{status: 200}
			if err := publish(t.Context(), &http.Client{Transport: rec}, "acme", "repo", strings.Repeat("a", 40), r, 1); err != nil {
				t.Fatal(err)
			}
			var batch []struct {
				Summary string `json:"summary"`
			}
			if err := json.Unmarshal(rec.bodies[1], &batch); err != nil {
				t.Fatal(err)
			}
			if len(batch[0].Summary) > 450 || strings.Contains(batch[0].Summary, secret[:len(secret)/2]) {
				t.Fatalf("secret prefix survived truncation (%s)", m.Pattern)
			}
		}
	}
	if count < 10 {
		t.Fatalf("corpus not exercised: %d", count)
	}
}

func TestReportRefusals(t *testing.T) {
	for _, status := range []int{301, 302, 400, 401, 500} {
		rec := &recorder{status: status}
		if err := publish(t.Context(), &http.Client{Transport: rec}, "acme", "repo", strings.Repeat("a", 40), sample(1), 1); err == nil {
			t.Fatalf("accepted %d", status)
		}
		if len(rec.requests) != 1 {
			t.Fatal("retried error")
		}
	}
	for _, raw := range []string{"", `{}`, `{"schema":"other","findings":[]}`, `{"schema":"secruna.scan/v1","findings":null}`, strings.Repeat(" ", maxResult+1), strings.Repeat("[", 10001) + strings.Repeat("]", 10001)} {
		if _, err := readResult(strings.NewReader(raw)); err == nil {
			t.Fatal("invalid result accepted")
		}
	}
	rec := &recorder{status: 200}
	if err := publish(t.Context(), &http.Client{Transport: rec}, "../elsewhere", "repo", strings.Repeat("a", 40), sample(1), 1); err == nil || len(rec.requests) != 0 {
		t.Fatal("invalid identity accepted")
	}
	t.Setenv("HTTP_PROXY", "http://example.com")
	t.Setenv("NO_PROXY", "*")
	client := newClient()
	tr, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatal("transport")
	}
	req, err := http.NewRequestWithContext(context.Background(), "PUT", "http://api.bitbucket.org", bytes.NewReader(nil))
	if err != nil {
		t.Fatal(err)
	}
	proxy, err := tr.Proxy(req)
	if err != nil || proxy.String() != "http://host.docker.internal:29418" {
		t.Fatal("ambient proxy used")
	}
	if !errors.Is(client.CheckRedirect(req, nil), http.ErrUseLastResponse) {
		t.Fatal("redirects enabled")
	}
}
