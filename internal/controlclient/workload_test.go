// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/rules/ruletest"
)

// workloadEnv builds a fake process environment from name/value pairs.
func workloadEnv(pairs ...string) map[string]string {
	env := make(map[string]string, len(pairs)/2)
	for i := 0; i+1 < len(pairs); i += 2 {
		env[pairs[i]] = pairs[i+1]
	}
	return env
}

func workloadFixture(t *testing.T, mode string, env map[string]string) WorkloadConfig {
	t.Helper()
	cfg, _ := loginFixture(t)
	return WorkloadConfig{
		Identity: mode, Origin: cfg.Origin, Version: cfg.Version, OS: cfg.OS, Arch: cfg.Arch,
		Now: cfg.Now, Random: bytes.NewReader(bytes.Repeat([]byte{7}, 64)), Getenv: func(k string) string { return env[k] },
	}
}

func workloadResult() string {
	var r map[string]any
	_ = json.Unmarshal([]byte(loginResult()), &r)
	delete(r, "user")
	r["expires_at"] = "2026-12-03T01:00:00Z"
	raw, _ := json.Marshal(r)
	return string(raw)
}

func TestWorkloadSourcesAndMemory(t *testing.T) {
	for _, mode := range []string{"github", "gitlab", "auto", "token"} {
		t.Run(mode, func(t *testing.T) {
			token := "{{secret:job:1}}" //nolint:gosec // G101: synthetic placeholder, not a credential.
			env := workloadEnv("SECRUNA_ID_TOKEN", token, "SECRUNA_ENROLMENT_TOKEN", token)
			if mode == "github" {
				env = workloadEnv("ACTIONS_ID_TOKEN_REQUEST_URL", "https://oidc.test/token?audience=old&job=1", "ACTIONS_ID_TOKEN_REQUEST_TOKEN", "{{secret:bearer:1}}")
			}
			cfg := workloadFixture(t, mode, env)
			enrolled, uploads, requests := 0, 0, 0
			cfg.Transport = handlerTransport{http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests++
				if r.URL.Host == "example.com" {
					var wire bytes.Buffer
					if err := r.Header.Write(&wire); err != nil {
						t.Fatal(err)
					}
					raw, err := io.ReadAll(r.Body)
					if err != nil {
						t.Fatal(err)
					}
					wire.Write(raw)
					r.Body = io.NopCloser(bytes.NewReader(raw))
					if bytes.Contains(wire.Bytes(), []byte("{{secret:bearer:1}}")) {
						t.Error("runner request bearer reached Control")
					}
				}
				switch r.URL.Path {
				case "/token":
					if r.URL.Query().Get("audience") != cfg.Origin || r.URL.Query().Get("job") != "1" || r.Header.Get("Authorization") != "Bearer {{secret:bearer:1}}" {
						t.Error("incorrect audience or bearer")
					}
					_, _ = io.WriteString(w, `{"value":"`+token+`"}`)
				case "/v1/device-auth/workload", "/v1/device-auth/token":
					enrolled++
					var body map[string]any
					if json.NewDecoder(r.Body).Decode(&body) != nil {
						t.Fatal("invalid body")
					}
					field := "id_token"
					if mode == "token" {
						field = "enrolment_token"
						if r.URL.Path != "/v1/device-auth/token" {
							t.Error("wrong token endpoint")
						}
					}
					if body[field] != token || body["key_storage"] != "memory" {
						t.Error("wrong token or storage")
					}
					der, _ := base64.StdEncoding.DecodeString(body["device_public_key"].(string))
					pub, err := x509.ParsePKIXPublicKey(der)
					if err != nil {
						t.Fatal(err)
					}
					proof, _ := base64.StdEncoding.DecodeString(body["proof"].(string))
					sum := sha256.Sum256([]byte(token))
					if !ed25519.Verify(pub.(ed25519.PublicKey), []byte("secruna-device-auth/v1\n"+hex.EncodeToString(sum[:])), proof) {
						t.Error("invalid proof")
					}
					reply := workloadResult()
					if mode == "token" {
						var response map[string]any
						_ = json.Unmarshal([]byte(reply), &response)
						delete(response, "expires_at")
						raw, _ := json.Marshal(response)
						reply = string(raw)
					}
					_, _ = io.WriteString(w, reply)
				case "/v1/device/scans":
					uploads++
					if r.Header.Get("Signature") == "" {
						t.Error("unsigned upload")
					}
					w.WriteHeader(201)
					_, _ = io.WriteString(w, `{"id":"scn_00000000000000000000000001"}`)
				default:
					t.Error("unexpected request")
				}
			})}
			s, err := EnrolWorkload(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = s.SendScan(t.Context(), "01900000-0000-7000-8000-000000000001", []byte{0x1f, 0x8b}); err != nil {
				t.Fatal(err)
			}
			want := 2
			if mode == "github" {
				want++
			}
			if enrolled != 1 || uploads != 1 || requests != want {
				t.Fatal("wrong request count")
			}
			s.Close()
			if _, err := s.SendScan(t.Context(), "01900000-0000-7000-8000-000000000001", []byte{0x1f, 0x8b}); err == nil || requests != want {
				t.Fatal("closed credentials remained usable")
			}
		})
	}
}

func TestWorkloadRejectSourcesBeforeNetwork(t *testing.T) {
	for _, tc := range []struct {
		name, mode string
		env        map[string]string
	}{
		{"absent", "auto", nil},
		{"unknown", "other", nil},
		{"partial", "auto", workloadEnv("ACTIONS_ID_TOKEN_REQUEST_URL", "https://oidc.test")},
		{"partial with gitlab", "auto", workloadEnv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "{{secret:bearer:1}}", "SECRUNA_ID_TOKEN", "{{secret:job:1}}")},
		{"ambiguous", "auto", workloadEnv("ACTIONS_ID_TOKEN_REQUEST_URL", "https://oidc.test", "ACTIONS_ID_TOKEN_REQUEST_TOKEN", "{{secret:bearer:1}}", "SECRUNA_ID_TOKEN", "{{secret:job:1}}")},
		{"no token fallback", "auto", workloadEnv("SECRUNA_ENROLMENT_TOKEN", "{{secret:enrolment:1}}")},
		{"missing github permission", "github", nil},
		{"missing gitlab", "gitlab", nil},
		{"missing token", "token", nil},
		{"oversize", "gitlab", workloadEnv("SECRUNA_ID_TOKEN", strings.Repeat("x", 16385))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := workloadFixture(t, tc.mode, tc.env)
			cfg.Transport = loginTransportFunc(func(*http.Request) (*http.Response, error) {
				t.Error("network reached")
				return nil, errors.New("unexpected")
			})
			if _, err := EnrolWorkload(t.Context(), cfg); err == nil {
				t.Fatal("accepted invalid sources")
			}
		})
	}
}

func TestWorkloadErrorsRedactTokens(t *testing.T) {
	token := "{{secret:job:1}}" //nolint:gosec // G101: synthetic placeholder, not a credential.
	for _, body := range []string{token, `{"value":""}`, `{"value":"` + strings.Repeat("x", 16385) + `"}`, strings.Repeat("[", 17) + strings.Repeat("]", 17), strings.Repeat("x", 65537), workloadResult()} {
		for _, status := range []int{200, 302, 401, 500} {
			cfg := workloadFixture(t, "github", workloadEnv("ACTIONS_ID_TOKEN_REQUEST_URL", "https://oidc.test/token", "ACTIONS_ID_TOKEN_REQUEST_TOKEN", token))
			calls := 0
			cfg.Transport = handlerTransport{http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls++
				w.Header().Set("Location", "https://other.test")
				w.WriteHeader(status)
				_, _ = io.WriteString(w, body)
			})}
			if _, err := EnrolWorkload(t.Context(), cfg); err == nil || strings.Contains(err.Error(), token) || calls != 1 {
				t.Fatal("invalid response accepted, leaked, or retried")
			}
		}
	}
	for _, mode := range []string{"gitlab", "token"} {
		cfg := workloadFixture(t, mode, workloadEnv("SECRUNA_ID_TOKEN", token, "SECRUNA_ENROLMENT_TOKEN", token))
		cfg.Transport = loginTransportFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New(token) })
		if _, err := EnrolWorkload(t.Context(), cfg); err == nil || strings.Contains(err.Error(), token) {
			t.Fatal("transport error leaked token")
		}
	}
}

func TestWorkloadRedactionCorpus(t *testing.T) {
	raw, err := os.ReadFile("testdata/workload-redaction.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte("\n")) {
		// The templates expand to token-shaped values: a JWT job token, an sct_ enrolment token.
		expanded, tokens, err := ruletest.Expand(line, "workload-redaction")
		if err != nil || len(tokens) != 1 {
			t.Fatalf("corpus line expands %d tokens: %v", len(tokens), err)
		}
		var vector struct{ Mode, Token string }
		if json.Unmarshal(expanded, &vector) != nil || vector.Token != tokens[0] {
			t.Fatal("invalid corpus")
		}
		for _, status := range []int{200, 401, 500} {
			cfg := workloadFixture(t, vector.Mode, workloadEnv("SECRUNA_ID_TOKEN", vector.Token, "SECRUNA_ENROLMENT_TOKEN", vector.Token, "ACTIONS_ID_TOKEN_REQUEST_URL", "https://oidc.test/token", "ACTIONS_ID_TOKEN_REQUEST_TOKEN", vector.Token))
			calls := 0
			cfg.Transport = handlerTransport{http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if r.URL.Path == "/token" {
					_, _ = io.WriteString(w, `{"value":"`+vector.Token+`"}`)
					return
				}
				w.WriteHeader(status)
				_, _ = io.WriteString(w, `{"error":"`+vector.Token+`"}`)
			})}
			_, err := EnrolWorkload(t.Context(), cfg)
			if err == nil || strings.Contains(err.Error(), vector.Token) {
				t.Fatal("enrolment response leaked a corpus token")
			}
			want := 1
			if vector.Mode == "github" {
				want = 2
			}
			if calls != want {
				t.Fatal("provider failure fell back")
			}
		}
	}
}

func TestWorkloadCustomEnvironmentAndAutoGitHub(t *testing.T) {
	for _, tc := range []struct {
		mode, name string
		env        map[string]string
		want       string
	}{
		{"gitlab", "JOB_ID", workloadEnv("JOB_ID", "{{secret:job:1}}"), "gitlab"},
		{"auto", "JOB_ID", workloadEnv("JOB_ID", "{{secret:job:1}}"), "gitlab"},
		{"auto", "", workloadEnv("ACTIONS_ID_TOKEN_REQUEST_URL", "https://oidc.test", "ACTIONS_ID_TOKEN_REQUEST_TOKEN", "{{secret:bearer:1}}"), "github"},
	} {
		cfg := workloadFixture(t, tc.mode, tc.env)
		cfg.TokenEnv = tc.name
		mode, _, _, err := cfg.source()
		if err != nil || mode != tc.want {
			t.Fatalf("source %q, %v", mode, err)
		}
	}
}

func TestWorkloadEnrolmentFailures(t *testing.T) {
	for _, change := range []func(*WorkloadConfig, *string){
		func(c *WorkloadConfig, _ *string) { c.Random = strings.NewReader("") },
		func(c *WorkloadConfig, _ *string) { c.Origin = "http://example.com" },
		func(c *WorkloadConfig, _ *string) { c.TokenEnv = "invalid-name" },
		func(_ *WorkloadConfig, r *string) {
			*r = strings.ReplaceAll(*r, "https://example.com", "https://other.test")
		},
		func(_ *WorkloadConfig, r *string) {
			*r = strings.ReplaceAll(*r, "dev_00000000000000000000000001", "dev_00000000000000000000000000")
		},
		func(_ *WorkloadConfig, r *string) {
			*r = strings.ReplaceAll(*r, "2026-12-03T01:00:00Z", "2026-12-02T01:00:00Z")
		},
		func(_ *WorkloadConfig, r *string) {
			*r = strings.ReplaceAll(*r, "2026-12-03T01:00:00Z", "2027-12-03T01:00:00Z")
		},
		func(_ *WorkloadConfig, r *string) { *r = strings.ReplaceAll(*r, "secruna.keyset/v1", "unknown") },
	} {
		cfg := workloadFixture(t, "gitlab", workloadEnv("SECRUNA_ID_TOKEN", "{{secret:job:1}}"))
		body := workloadResult()
		change(&cfg, &body)
		cfg.Transport = handlerTransport{http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) })}
		if _, err := EnrolWorkload(t.Context(), cfg); err == nil {
			t.Fatal("invalid enrolment accepted")
		}
	}
}

// A missing identity is reported as such before the build and host checks, so that a development build (version
// 0.0.0-dev) and a CI job without the permission both name the cause; the GitHub refusal names the permission.
func TestWorkloadSourceRefusalFirst(t *testing.T) {
	for _, tc := range []struct{ mode, want string }{
		{"github", "permissions: id-token: write"},
		{"gitlab", "identity source missing"},
		{"auto", "identity source missing"},
		{"token", "identity source missing"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			cfg := workloadFixture(t, tc.mode, nil)
			cfg.Version = "0.0.0-dev"
			if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

func TestWorkloadGitHubCountEnvelope(t *testing.T) {
	client := &http.Client{Transport: handlerTransport{http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"count":1,"value":"{{secret:job:1}}"}`)
	})}}
	token, err := githubJobToken(t.Context(), client, "https://oidc.test/token", "{{secret:bearer:1}}")
	if err != nil || token != "{{secret:job:1}}" { //nolint:gosec // G101: compares a synthetic placeholder, not a credential.
		t.Fatalf("count envelope refused: %v", err)
	}
}
