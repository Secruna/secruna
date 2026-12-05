// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"time"

	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/secrets"
)

const maxResult = 32 << 20

func newClient() *http.Client {
	proxy := &url.URL{Scheme: "http", Host: "host.docker.internal:29418"}
	return &http.Client{
		Timeout: 15 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext, ResponseHeaderTimeout: 10 * time.Second, MaxResponseHeaderBytes: 32 << 10},
	}
}

func readResult(reader io.Reader) (schema.Result, error) {
	var r schema.Result
	b, err := io.ReadAll(io.LimitReader(reader, maxResult+1))
	if err != nil {
		return r, fmt.Errorf("read result: %w", err)
	}
	if len(b) > maxResult {
		return r, errors.New("result too large")
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return r, errors.New("invalid scan result")
	}
	if r.Schema != "secruna.scan/v1" || r.Findings == nil {
		return r, errors.New("missing scan result")
	}
	return r, nil
}

func publish(ctx context.Context, client *http.Client, workspace, repo, commit string, r schema.Result, code int) error {
	slug := regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$`)
	if !slug.MatchString(workspace) || !slug.MatchString(repo) || !regexp.MustCompile(`^[a-fA-F0-9]{40}$`).MatchString(commit) {
		return errors.New("invalid repository identity")
	}
	result := "FAILED"
	var run struct {
		Complete bool `json:"complete"`
		ExitCode *int `json:"exit_code"`
	}
	if err := json.Unmarshal(r.Run, &run); err != nil {
		return errors.New("invalid run metadata")
	}
	if run.ExitCode == nil || *run.ExitCode != code {
		return errors.New("inconsistent scan exit")
	}
	if code == 0 && run.Complete {
		result = "PASSED"
	}
	details := fmt.Sprintf("Scan exit %d. %d findings.", code, len(r.Findings))
	if len(r.Findings) > 1000 {
		details += " Annotations truncated: 1000 of " + strconv.Itoa(len(r.Findings)) + " findings shown."
	}
	if !run.Complete || len(r.NotAssessed) > 0 {
		details += " Some checks were not assessed."
	}
	endpoint := "http://api.bitbucket.org/2.0/repositories/" + workspace + "/" + repo + "/commit/" + commit + "/reports/secruna-scan"
	report := map[string]any{"title": "Secruna Scan", "reporter": "Secruna", "report_type": "SECURITY", "result": result, "details": details}
	if err := send(ctx, client, http.MethodPut, endpoint, report); err != nil {
		return err
	}
	redact := func(s string, n int) string { return secrets.Default().RedactLimit(s, secrets.FormLog, n) }
	for start := 0; start < min(len(r.Findings), 1000); start += 100 {
		batch := make([]map[string]any, 0, 100)
		for i := start; i < min(start+100, len(r.Findings), 1000); i++ {
			f := r.Findings[i]
			// An unknown severity is shown as HIGH, never understated.
			severity := "HIGH"
			switch f.Severity {
			case "critical":
				severity = "CRITICAL"
			case "medium":
				severity = "MEDIUM"
			case "low", "info":
				severity = "LOW"
			}
			id := fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%d:%s", i, f.Fingerprint))))
			// The message may quote configuration content, so only the rule id and title leave the
			// runner; the full message stays in the job log and the report files.
			a := map[string]any{"external_id": id, "annotation_type": "VULNERABILITY", "severity": severity, "summary": redact(f.RuleID+": "+f.Title, 450)}
			if f.Location.Path != "" {
				a["path"] = redact(f.Location.Path, 1024)
				if f.Location.StartLine > 0 {
					a["line"] = f.Location.StartLine
				}
			}
			batch = append(batch, a)
		}
		if err := send(ctx, client, http.MethodPost, endpoint+"/annotations", batch); err != nil {
			return err
		}
	}
	return nil
}

func send(ctx context.Context, client *http.Client, method, endpoint string, payload any) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("encode report: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(data)) //nolint:gosec // G704: publish constructs a fixed API authority from validated path segments; redirects are disabled.
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := client.Do(req) //nolint:gosec // G704: production client fixes the proxy and refuses redirects; tests inject only a recording transport.
	if err != nil {
		return errors.New("report transport failed")
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Errorf("report HTTP status %d", res.StatusCode)
	}
	return nil
}

func run(ctx context.Context, args []string, reader io.Reader, client *http.Client) int {
	fail := func() int { fmt.Fprintln(os.Stderr, "Code Insights reporting failed; not assessed"); return 2 }
	if len(args) != 4 {
		return fail()
	}
	code, err := strconv.Atoi(args[0])
	if err != nil || code < 0 || code > 2 {
		return fail()
	}
	r, err := readResult(reader)
	if err != nil {
		return fail()
	}
	ctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	if err := publish(ctx, client, args[1], args[2], args[3], r, code); err != nil {
		return fail()
	}
	return 0
}
func main() { os.Exit(run(context.Background(), os.Args[1:], os.Stdin, newClient())) }
