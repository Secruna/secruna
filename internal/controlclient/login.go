// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/secruna/secruna/pkg/sign"
)

// Challenge is the public RFC 8628 challenge (control-plane §4.1).
type Challenge struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

// Device contains only the public enrolment and pinned organisation keys.
type Device struct {
	Schema     string          `json:"schema"`
	DeviceID   string          `json:"device_id"`
	OrgID      string          `json:"org_id"`
	OrgName    string          `json:"org_name"`
	User       string          `json:"user"`
	ControlURL string          `json:"control_url"`
	KeyStorage string          `json:"key_storage"`
	PublicKey  string          `json:"public_key"`
	Keyset     json.RawMessage `json:"keyset"`
	Label      string          `json:"device_label"`
	SyncTimer  string          `json:"sync_timer"`
	EnrolledAt string          `json:"enrolled_at"`
}

// LoginConfig injects the clock, wait, stored device key and interactive display.
// Existing selects browser-confirmed refresh using the same private key.
type LoginConfig struct {
	// SystemFile overrides the system Control pin path for an embedding client.
	// Empty uses the platform's system path. OrgID selects an organisation when known.
	SystemFile, OrgID                                             string
	Origin, Home, KeyStorage, Label, OS, OSVersion, Arch, Version string
	Key                                                           ed25519.PrivateKey
	Existing                                                      *Device
	Now                                                           func() time.Time
	Wait                                                          func(context.Context, time.Duration) error
	Show                                                          func(context.Context, Challenge, string) error
	Transport                                                     http.RoundTripper
	Clients                                                       []LoginClient
}

type loginStart struct {
	ClientID   string        `json:"client_id"`
	PublicKey  string        `json:"device_public_key"`
	KeyAlg     string        `json:"key_alg"`
	KeyStorage string        `json:"key_storage"`
	Label      string        `json:"device_label"`
	OS         string        `json:"os"`
	OSVersion  string        `json:"os_version"`
	Arch       string        `json:"arch"`
	Version    string        `json:"secruna_version"`
	Clients    []LoginClient `json:"clients"`
	Existing   string        `json:"existing_device_id,omitempty"`
}

// LoginClient is one detected agent client and its version, sent as a host fact.
type LoginClient struct {
	Client  string `json:"client"`
	Version string `json:"version"`
}

func clientsOK(clients []LoginClient) bool {
	if len(clients) > 16 {
		return false
	}
	for _, c := range clients {
		if !textOK(c.Client, 32) || !textOK(c.Version, 64) {
			return false
		}
	}
	return true
}

type loginResultBody struct {
	DeviceID string `json:"device_id"`
	OrgID    string `json:"org_id"`
	OrgName  string `json:"org_name"`
	User     struct {
		ID      string `json:"id"`
		Display string `json:"display"`
	} `json:"user"`
	ControlURL string          `json:"control_url"`
	Keyset     json.RawMessage `json:"keyset"`
	ServerTime string          `json:"server_time"`
}

type loginPoll struct {
	GrantType  string `json:"grant_type"`
	ClientID   string `json:"client_id"`
	DeviceCode string `json:"device_code"`
	Proof      string `json:"proof"`
}

func originOK(s string) bool {
	u, e := url.Parse(s)
	return e == nil && len(s) <= 2048 && u.Scheme == "https" && u.Host != "" && u.User == nil && u.Path == "" && u.RawQuery == "" && u.Fragment == "" && !u.ForceQuery && u.String() == s && strings.IndexFunc(u.Host, func(r rune) bool { return r > 127 }) < 0
}
func labelOK(s string) bool { return regexp.MustCompile(`^[A-Za-z0-9 ._-]{1,64}$`).MatchString(s) }
func wireID(s, prefix string) bool {
	return regexp.MustCompile(`^`+prefix+`_[0-7][0-9a-hjkmnp-tv-z]{25}$`).MatchString(s) && s != prefix+"_00000000000000000000000000"
}

func textOK(s string, maxLength int) bool {
	return s != "" && len(s) <= maxLength && strings.IndexFunc(s, func(r rune) bool { return r < 32 || r == 127 }) < 0
}

func loginDecode(raw []byte, v any) error {
	if len(raw) > 64<<10 || !boundedJSON(raw, 16) {
		return errors.New("controlclient: login response limits exceeded")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(v) != nil || dec.Decode(new(any)) != io.EOF {
		return errors.New("controlclient: invalid login response")
	}
	return nil
}

func loginMetadataOK(c LoginConfig) bool {
	return originOK(c.Origin) && labelOK(c.Label) && (c.KeyStorage == "file" || c.KeyStorage == "os_keychain") &&
		(c.OS == "linux" || c.OS == "darwin" || c.OS == "windows") && textOK(c.OSVersion, 128) &&
		textOK(c.Arch, 32) && clientsOK(c.Clients) && regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`).MatchString(c.Version)
}

// Login performs proof-of-possession enrolment without writing state. The caller
// stores the key before calling and promotes it before atomically saving Device.
func Login(ctx context.Context, c LoginConfig) (Device, error) {
	var empty Device
	pinnedURL, pinnedOrg, pinErr := systemPin(ctx, c.SystemFile)
	if pinErr != nil {
		return empty, pinErr
	}
	if pinnedURL != "" {
		if c.Origin != pinnedURL || (c.OrgID != "" && c.OrgID != pinnedOrg) || (c.Existing != nil && c.Existing.OrgID != pinnedOrg) {
			return empty, errors.New("controlclient: login target differs from system Control pin")
		}
		c.OrgID = pinnedOrg
	}
	if !loginMetadataOK(c) || c.Now == nil || c.Wait == nil || c.Show == nil || len(c.Key) != ed25519.PrivateKeySize {
		return empty, errors.New("controlclient: invalid login configuration")
	}
	der, err := x509.MarshalPKIXPublicKey(c.Key.Public())
	if err != nil {
		return empty, errors.New("controlclient: invalid public key")
	}
	pub := base64.StdEncoding.EncodeToString(der)
	start := loginStart{ClientID: "secruna-cli", PublicKey: pub, KeyAlg: "ed25519", KeyStorage: c.KeyStorage, Label: c.Label, OS: c.OS, OSVersion: c.OSVersion, Arch: c.Arch, Version: c.Version, Clients: append([]LoginClient{}, c.Clients...)}
	if c.Existing != nil {
		if !wireID(c.Existing.DeviceID, "dev") || c.Existing.ControlURL != c.Origin || c.Existing.PublicKey != pub {
			return empty, errors.New("controlclient: refresh identity mismatch")
		}
		start.Existing = c.Existing.DeviceID
	}
	client := &http.Client{Transport: c.Transport, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	raw, status, err := loginPost(ctx, client, c.Origin+"/v1/device-auth/start", start)
	if err != nil {
		return empty, err
	}
	if status != 200 {
		return empty, errors.New("controlclient: login start refused")
	}
	var challenge Challenge
	if loginDecode(raw, &challenge) != nil || !regexp.MustCompile(`^[A-Za-z0-9_-]{32,128}$`).MatchString(challenge.DeviceCode) || !regexp.MustCompile(`^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$`).MatchString(challenge.UserCode) || challenge.Interval < 1 || challenge.Interval > 600 || challenge.ExpiresIn < 1 || challenge.ExpiresIn > 600 {
		return empty, errors.New("controlclient: invalid device challenge")
	}
	for _, s := range []string{challenge.VerificationURI, challenge.VerificationURIComplete} {
		u, e := url.Parse(s)
		if e != nil || len(s) > 2048 || u.Scheme+"://"+u.Host != c.Origin || u.User != nil || u.Fragment != "" || u.Path != "/device" {
			return empty, errors.New("controlclient: invalid verification URL")
		}
	}
	hash := sha256.Sum256(c.Key.Public().(ed25519.PublicKey))
	expires := c.Now().Add(time.Duration(challenge.ExpiresIn) * time.Second)
	if err = c.Show(ctx, challenge, hex.EncodeToString(hash[:])[:12]); err != nil {
		return empty, errors.New("controlclient: challenge display failed")
	}
	poll := loginPoll{"urn:ietf:params:oauth:grant-type:device_code", "secruna-cli", challenge.DeviceCode, base64.StdEncoding.EncodeToString(ed25519.Sign(c.Key, []byte("secruna-device-auth-v1:"+challenge.DeviceCode)))}
	interval := time.Duration(challenge.Interval) * time.Second
	for attempts := 0; attempts < 600; attempts++ {
		if !c.Now().Add(interval).Before(expires) {
			return empty, errors.New("controlclient: device challenge expired")
		}
		if err = c.Wait(ctx, interval); err != nil {
			return empty, err
		}
		raw, status, err = loginPost(ctx, client, c.Origin+"/v1/device-auth/poll", poll)
		if err != nil {
			return empty, err
		}
		if status == 200 {
			var result loginResultBody
			if loginDecode(raw, &result) != nil {
				return empty, errors.New("controlclient: invalid enrolment result")
			}
			return enrolled(c, pub, result)
		}
		var problem struct {
			Error string `json:"error"`
			Code  string `json:"code"`
		}
		if status != 400 || json.Unmarshal(raw, &problem) != nil {
			return empty, errors.New("controlclient: device authorization refused")
		}
		if problem.Code != "" && problem.Code != "device_auth."+problem.Error {
			return empty, errors.New("controlclient: inconsistent device error")
		}
		switch problem.Error {
		case "authorization_pending":
		case "slow_down":
			interval += 5 * time.Second
		default:
			return empty, errors.New("controlclient: device authorization refused")
		}
	}
	return empty, errors.New("controlclient: polling limit exceeded")
}

// TokenEnrolmentRequest is the body of POST /v1/device-auth/token: the host facts of a device-code start, the token, the
// asserted user and the proof of possession of the new key.
type TokenEnrolmentRequest struct {
	ClientID     string        `json:"client_id"`
	PublicKey    string        `json:"device_public_key"`
	KeyAlg       string        `json:"key_alg"`
	KeyStorage   string        `json:"key_storage"`
	Label        string        `json:"device_label"`
	OS           string        `json:"os"`
	OSVersion    string        `json:"os_version"`
	Arch         string        `json:"arch"`
	Version      string        `json:"secruna_version"`
	Clients      []LoginClient `json:"clients"`
	Token        string        `json:"enrolment_token"`
	AssertedUser string        `json:"asserted_user,omitempty"`
	Proof        string        `json:"proof"`
}

// PostEnrolment posts a token enrolment to an HTTPS Control origin. The endpoint
// is fixed; host facts use the same validation as interactive login.
func PostEnrolment(ctx context.Context, transport RoundTripper, origin string, body TokenEnrolmentRequest) ([]byte, int, error) {
	return postEnrolment(ctx, transport, origin, body, "")
}

func postEnrolment(ctx context.Context, transport RoundTripper, origin string, body TokenEnrolmentRequest, systemFile string) ([]byte, int, error) {
	pinnedURL, pinnedOrg, err := systemPin(ctx, systemFile)
	if err != nil {
		return nil, 0, err
	}
	if pinnedURL != "" && origin != pinnedURL {
		return nil, 0, errors.New("controlclient: login target differs from system Control pin")
	}
	facts := LoginConfig{
		Origin: origin, KeyStorage: body.KeyStorage, Label: body.Label, OS: body.OS,
		OSVersion: body.OSVersion, Arch: body.Arch, Version: body.Version, Clients: body.Clients,
	}
	if !loginMetadataOK(facts) || body.ClientID != "secruna-cli" || body.KeyAlg != "ed25519" {
		return nil, 0, errors.New("controlclient: invalid enrolment configuration")
	}
	client := &http.Client{Transport: transport, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	raw, status, err := loginPost(ctx, client, origin+"/v1/device-auth/token", body)
	if err != nil {
		return nil, 0, err
	}
	if pinnedURL != "" && status == http.StatusOK {
		var result loginResultBody
		if loginDecode(raw, &result) != nil || result.OrgID != pinnedOrg || result.ControlURL != pinnedURL {
			return nil, 0, errors.New("controlclient: enrolment result differs from system Control pin")
		}
	}
	return raw, status, nil
}

func loginPost(ctx context.Context, c *http.Client, target string, body any) ([]byte, int, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, 0, errors.New("controlclient: invalid login request")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(raw))
	if err != nil {
		return nil, 0, errors.New("controlclient: invalid login request")
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := c.Do(req)
	if err != nil {
		return nil, 0, errors.New("controlclient: login transport failed")
	}
	raw, err = io.ReadAll(io.LimitReader(res.Body, (64<<10)+1))
	closeErr := res.Body.Close()
	if err != nil || closeErr != nil || len(raw) > 64<<10 || !boundedJSON(raw, 16) {
		return nil, 0, errors.New("controlclient: invalid login response")
	}
	return raw, res.StatusCode, nil
}

func enrolled(c LoginConfig, pub string, r loginResultBody) (Device, error) {
	var d Device
	if (c.OrgID != "" && r.OrgID != c.OrgID) || !wireID(r.DeviceID, "dev") || !wireID(r.OrgID, "org") || !wireID(r.User.ID, "usr") || !textOK(r.User.Display, 320) || !textOK(r.OrgName, 200) || r.ControlURL != c.Origin || !validPins(r.Keyset) {
		return d, errors.New("controlclient: invalid enrolment identity or pins")
	}
	if _, err := time.Parse(time.RFC3339Nano, r.ServerTime); err != nil {
		return d, errors.New("controlclient: invalid enrolment time")
	}
	if c.Existing != nil {
		d = *c.Existing
		if r.DeviceID != d.DeviceID || r.OrgID != d.OrgID {
			return Device{}, errors.New("controlclient: refresh changed identity")
		}
		d.Keyset = r.Keyset
		return d, nil
	}
	return Device{Schema: "secruna.device/v1", DeviceID: r.DeviceID, OrgID: r.OrgID, OrgName: r.OrgName, User: r.User.Display, ControlURL: c.Origin, KeyStorage: c.KeyStorage, PublicKey: pub, Keyset: r.Keyset, Label: c.Label, SyncTimer: "unavailable", EnrolledAt: c.Now().UTC().Format(time.RFC3339Nano)}, nil
}

func validPins(raw []byte) bool {
	if len(raw) > 64<<10 || !boundedJSON(raw, 16) {
		return false
	}
	ks, err := sign.LoadKeySet(raw)
	return err == nil && sign.CheckRelease(ks) == nil
}
