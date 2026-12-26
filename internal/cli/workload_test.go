// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWorkloadCLI(t *testing.T) {
	for _, mode := range []string{"github", "gitlab", "token"} {
		for _, command := range []string{"scan", "login"} {
			t.Run(mode+"/"+command, func(t *testing.T) {
				home := t.TempDir()
				t.Setenv("SECRUNA_HOME", home)
				t.Setenv("CI", "true")
				token := "{{secret:job:1}}" //nolint:gosec // G101: synthetic placeholder, not a credential.
				t.Setenv("SECRUNA_ID_TOKEN", token)
				t.Setenv("SECRUNA_ENROLMENT_TOKEN", token)
				t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "https://oidc.test/token")
				t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "{{secret:bearer:1}}")
				requests, uploads := 0, 0
				transport := syncRoundTrip(func(r *http.Request) (*http.Response, error) {
					requests++
					body, status := "", 200
					switch r.URL.Path {
					case "/token":
						body = `{"value":"` + token + `"}`
					case "/v1/device-auth/workload", "/v1/device-auth/token":
						d := loginDeviceFixture(t)
						raw, _ := json.Marshal(map[string]any{"device_id": d.DeviceID, "org_id": d.OrgID, "org_name": token, "control_url": "https://example.com", "keyset": d.Keyset, "server_time": "2026-12-14T10:00:00Z", "expires_at": "2026-12-14T11:00:00Z"})
						body = string(raw)
					case "/v1/device/scans":
						uploads++
						zr, err := gzip.NewReader(r.Body)
						if err != nil {
							t.Fatal(err)
						}
						raw, _ := io.ReadAll(zr)
						_ = zr.Close()
						if bytes.Contains(raw, []byte(token)) {
							t.Error("job token in upload report")
						}
						status, body = 201, `{"id":"scn_00000000000000000000000001"}`
					default:
						t.Errorf("unexpected path %s", r.URL.Path)
					}
					return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
				})
				ctx := withUploadDeps(t.Context(), uploadDeps{now: func() time.Time { return uploadNow }, rand: bytes.NewReader(bytes.Repeat([]byte{7}, 128)), transport: transport})
				var out, errs bytes.Buffer
				args := []string{command, "--workload-identity", mode, "--control-url", "https://example.com"}
				if command == "scan" {
					args = append(args, "--upload-required", "--today", "2026-12-14", "--output", "json", uploadRepo(t))
				}
				code := Run(ctx, args, &out, &errs, Build{Version: "v0.1.0"})
				if code > 1 {
					t.Fatalf("exit %d: %s", code, errs.String())
				}
				if command == "scan" && (uploads != 1 || !strings.Contains(errs.String(), "uploaded to")) {
					t.Fatal("scan not uploaded")
				}
				if command == "login" && (uploads != 0 || !strings.Contains(out.String(), "process exits")) {
					t.Fatal("missing login lifetime diagnostic")
				}
				if requests < 1 || strings.Contains(out.String()+errs.String(), token) || strings.Contains(out.String()+errs.String(), "{{secret:bearer:1}}") {
					t.Fatal("token leaked or enrolment not attempted")
				}
				entries, err := os.ReadDir(home)
				if err != nil || len(entries) != 0 {
					t.Fatalf("workload wrote state: %v %v", entries, err)
				}
			})
		}
	}
}

func TestWorkloadOfflineCI(t *testing.T) {
	for _, provider := range []string{"github", "gitlab"} {
		t.Run(provider, func(t *testing.T) {
			t.Setenv("CI", "true")
			t.Setenv("SECRUNA_HOME", t.TempDir())
			t.Setenv("SECRUNA_ID_TOKEN", "")
			t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "")
			t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "")
			t.Setenv("GITHUB_ACTIONS", "")
			t.Setenv("GITLAB_CI", "")
			if provider == "github" {
				t.Setenv("GITHUB_ACTIONS", "true")
				t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "https://oidc.test/token")
				t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "{{secret:bearer:1}}")
			} else {
				t.Setenv("GITLAB_CI", "true")
				t.Setenv("SECRUNA_ID_TOKEN", "{{secret:job:1}}")
			}
			calls := 0
			transport := syncRoundTrip(func(*http.Request) (*http.Response, error) {
				calls++
				t.Error("offline scan connected")
				return nil, errors.New("unexpected request")
			})
			code, _ := scanWith(t, t.TempDir(), transport, time.Second, uploadRepo(t))
			if code > 1 || calls != 0 {
				t.Fatalf("exit %d, connections %d", code, calls)
			}
		})
	}
}

func TestWorkloadInvalidCLI(t *testing.T) {
	t.Setenv("SECRUNA_HOME", filepath.Join(t.TempDir(), "absent"))
	for _, args := range [][]string{
		{"scan", "--workload-identity", "gitlab"},
		{"scan", "--upload", "--workload-identity", "unknown"},
		{"scan", "--upload", "--no-upload", "--workload-identity", "gitlab"},
		{"login", "--managed", "--workload-identity", "gitlab"},
	} {
		var out, errs bytes.Buffer
		if code := Run(t.Context(), args, &out, &errs, Build{}); code != ExitUsage {
			t.Fatalf("%v: exit %d", args, code)
		}
	}
}

func TestWorkloadCLIRefusalRedaction(t *testing.T) {
	for _, mode := range []string{"gitlab", "token"} {
		for _, required := range []bool{false, true} {
			t.Setenv("SECRUNA_HOME", t.TempDir())
			token := "{{secret:enrolment:1}}" //nolint:gosec // G101: synthetic placeholder, not a credential.
			t.Setenv("SECRUNA_ID_TOKEN", token)
			t.Setenv("SECRUNA_ENROLMENT_TOKEN", token)
			calls := 0
			transport := syncRoundTrip(func(r *http.Request) (*http.Response, error) {
				calls++
				return &http.Response{StatusCode: 401, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"error":"` + token + `"}`)), Request: r}, nil
			})
			ctx := withUploadDeps(t.Context(), uploadDeps{now: func() time.Time { return uploadNow }, rand: bytes.NewReader(bytes.Repeat([]byte{7}, 64)), transport: transport})
			var out, errs bytes.Buffer
			args := []string{"scan", "--upload", "--workload-identity", mode, "--control-url", "https://example.com", "--fail-on", "none", "--today", "2026-12-14", "--output", "json"}
			if required {
				args = append(args, "--upload-required")
			}
			args = append(args, uploadRepo(t))
			code := Run(ctx, args, &out, &errs, Build{Version: "0.1.0"})
			want := ExitOK
			if required {
				want = ExitInternal
			}
			if code != want || calls != 1 || !strings.Contains(errs.String(), "not uploaded") || out.Len() == 0 || strings.Contains(out.String()+errs.String(), token) {
				t.Fatalf("refusal exit %d, calls %d; expected %d and one request", code, calls, want)
			}
		}
	}
}

func TestWorkloadFlagsRequireIdentity(t *testing.T) {
	for _, enrolled := range []bool{false, true} {
		for _, upload := range []bool{false, true} {
			for _, flag := range []string{"--control-url=https://other.test", "--control-url=https://app.secruna.com", "--control-url=", "--workload-token-env=CUSTOM_ID_TOKEN", "--workload-token-env=SECRUNA_ID_TOKEN", "--workload-token-env="} {
				t.Run(fmt.Sprintf("enrolled=%t/upload=%t/%s", enrolled, upload, flag), func(t *testing.T) {
					home := t.TempDir()
					if enrolled {
						enrolledHome(t, home)
					}
					t.Setenv("SECRUNA_HOME", home)
					calls := 0
					transport := syncRoundTrip(func(*http.Request) (*http.Response, error) {
						calls++
						return nil, errors.New("unexpected request")
					})
					args := []string{flag, uploadRepo(t)}
					if upload {
						args = append(args, "--upload")
					}
					code, diagnostic := scanWith(t, home, transport, time.Second, args...)
					if code != ExitUsage || calls != 0 || !strings.Contains(diagnostic, "requires --workload-identity") {
						t.Fatalf("exit %d, requests %d, identity diagnostic present=%t", code, calls, strings.Contains(diagnostic, "requires --workload-identity"))
					}
				})
			}
		}
	}
}
