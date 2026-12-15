// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// WorkloadConfig supplies explicit CI identity, process environment, entropy and clock.
// Transport may be injected; it must honour request cancellation.
type WorkloadConfig struct {
	Identity, TokenEnv, Origin, Version, OS, Arch string
	Getenv                                        func(string) string
	Random                                        io.Reader
	Now                                           func() time.Time
	Transport                                     RoundTripper
}

// Validate checks identity availability, then the configuration, without making requests. A missing identity is
// reported first, so that its refusal names the cause on any build.
func (c WorkloadConfig) Validate() error {
	if c.Getenv == nil {
		return errors.New("workload: invalid configuration")
	}
	if _, _, _, err := c.source(); err != nil {
		return err
	}
	if !originOK(c.Origin) || c.Random == nil || c.Now == nil ||
		!regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`).MatchString(c.Version) ||
		(c.OS != "linux" && c.OS != "darwin" && c.OS != "windows") || !textOK(c.Arch, 32) {
		return errors.New("workload: invalid configuration")
	}
	return nil
}

func (c WorkloadConfig) source() (mode, token, endpoint string, err error) {
	refused := errors.New("workload: identity source missing, incomplete or ambiguous")
	name := c.TokenEnv
	if name == "" {
		name = "SECRUNA_ID_TOKEN"
	}
	if !regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`).MatchString(name) {
		return "", "", "", refused
	}
	mode = c.Identity
	endpoint = c.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL")
	bearer := c.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
	if mode == "auto" {
		github := endpoint != "" && bearer != ""
		gitlab := c.Getenv(name) != ""
		if (endpoint != "") != (bearer != "") || github == gitlab {
			return "", "", "", refused
		}
		mode = "gitlab"
		if github {
			mode = "github"
		}
	}
	switch mode {
	case "github":
		if endpoint == "" || bearer == "" {
			return "", "", "", errors.New("workload: GitHub requires permissions: id-token: write")
		}
		u, e := url.Parse(endpoint)
		if e != nil || len(endpoint) > 8192 || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || !textOK(bearer, 16<<10) {
			return "", "", "", refused
		}
		q, e := url.ParseQuery(u.RawQuery)
		if e != nil {
			return "", "", "", refused
		}
		q.Set("audience", c.Origin)
		u.RawQuery = q.Encode()
		return mode, bearer, u.String(), nil
	case "gitlab":
		token = c.Getenv(name)
	case "token":
		token = c.Getenv("SECRUNA_ENROLMENT_TOKEN")
	default:
		return "", "", "", errors.New("workload: expected github, gitlab, auto or token")
	}
	limit := 16 << 10
	if mode == "token" {
		limit = 64
	}
	if !textOK(token, limit) {
		return "", "", "", refused
	}
	return mode, token, "", nil
}

// Workload holds one ephemeral enrolment. Close discards its signing key.
// It exposes only scan upload, and never saves device credentials or queues retries.
type Workload struct {
	client *Client
	key    ed25519.PrivateKey
}

// Close erases the private key held by this session.
func (s *Workload) Close() {
	s.client.mu.Lock()
	defer s.client.mu.Unlock()
	clear(s.key)
	s.client.revoked = true
}

// SendScan uploads with the in-memory key; a refused request is not retried on disk.
func (s *Workload) SendScan(ctx context.Context, id string, body []byte) (string, error) {
	r, err := s.client.SendScan(ctx, ScanUpload{ClientScanID: id, Gzip: body})
	return r.ID, err
}

type workloadRequest struct {
	loginStart
	IDToken string `json:"id_token,omitempty"`
	Token   string `json:"enrolment_token,omitempty"`
	Proof   string `json:"proof"`
}

type workloadResultBody struct {
	loginResultBody
	ExpiresAt string `json:"expires_at,omitempty"`
}

// EnrolWorkload obtains the selected token and proves possession of a fresh memory key.
// Provider failure never selects another source. Errors contain no input or response text.
func EnrolWorkload(ctx context.Context, c WorkloadConfig) (*Workload, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	mode, token, endpoint, err := c.source()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	transport := c.Transport
	if transport == nil {
		transport = ScanTransport()
	}
	client := &http.Client{Transport: transport, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if mode == "github" {
		token, err = githubJobToken(ctx, client, endpoint, token)
		if err != nil {
			return nil, err
		}
	}
	_, key, err := ed25519.GenerateKey(c.Random)
	if err != nil {
		return nil, errors.New("workload: key generation failed")
	}
	keep := false
	defer func() {
		if !keep {
			clear(key)
		}
	}()
	der, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return nil, errors.New("workload: invalid public key")
	}
	digest := sha256.Sum256([]byte(token))
	req := workloadRequest{loginStart: loginStart{ClientID: "secruna-cli", PublicKey: base64.StdEncoding.EncodeToString(der), KeyAlg: "ed25519", KeyStorage: "memory", Label: "ci", OS: c.OS, OSVersion: "unknown", Arch: c.Arch, Version: c.Version, Clients: []LoginClient{}}, Proof: base64.StdEncoding.EncodeToString(ed25519.Sign(key, []byte("secruna-device-auth/v1\n"+hex.EncodeToString(digest[:]))))}
	path := "/v1/device-auth/workload"
	req.IDToken = token
	if mode == "token" {
		path = "/v1/device-auth/token"
		req.IDToken = ""
		req.Token = token
	}
	raw, status, err := loginPost(ctx, client, c.Origin+path, req)
	if err != nil || status != 200 {
		return nil, errors.New("workload: enrolment failed")
	}
	var result workloadResultBody
	if loginDecode(raw, &result) != nil || !wireID(result.DeviceID, "dev") || !wireID(result.OrgID, "org") || result.ControlURL != c.Origin || !textOK(result.OrgName, 200) || !validPins(result.Keyset) {
		return nil, errors.New("workload: invalid enrolment response")
	}
	at, err := time.Parse(time.RFC3339Nano, result.ServerTime)
	if err != nil {
		return nil, errors.New("workload: invalid enrolment time")
	}
	if mode != "token" || result.ExpiresAt != "" {
		expires, e := time.Parse(time.RFC3339Nano, result.ExpiresAt)
		if e != nil || !expires.After(at) || expires.Sub(at) > 6*time.Hour {
			return nil, errors.New("workload: invalid enrolment lifetime")
		}
	}
	// Empty Home deliberately refuses persistent clock correction and revocation writes.
	// Those responses fail closed; this short-lived process can enrol afresh on the next run.
	cfg := Config{Origin: c.Origin, DeviceID: result.DeviceID, Version: c.Version, OS: c.OS, Arch: c.Arch, Now: c.Now, Key: func(context.Context) (ed25519.PrivateKey, error) { return key, nil }}
	s := &Workload{client: &Client{cfg: cfg, http: client}, key: key}
	keep = true
	return s, nil
}

func githubJobToken(ctx context.Context, client *http.Client, endpoint, bearer string) (string, error) {
	refused := errors.New("workload: GitHub token request failed; check permissions: id-token: write")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", refused
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	res, err := client.Do(req)
	if err != nil {
		return "", refused
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, (64<<10)+1))
	closeErr := res.Body.Close()
	var body struct {
		Value string `json:"value"`
		Count int    `json:"count,omitempty"`
	}
	if err != nil || closeErr != nil || res.StatusCode != 200 || loginDecode(raw, &body) != nil || !textOK(body.Value, 16<<10) || strings.ContainsAny(body.Value, "\r\n") {
		return "", refused
	}
	return body.Value, nil
}
