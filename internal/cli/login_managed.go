// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/secruna/secruna/internal/config"
	"github.com/secruna/secruna/internal/controlclient"
	"github.com/secruna/secruna/internal/guard/doctor"
	"github.com/secruna/secruna/internal/managed"
	"github.com/secruna/secruna/pkg/sign"
)

// managedDeps are the managed configuration, the transport to Control and the host and user names of the label
// template.
type managedDeps struct {
	load      func(context.Context) managed.Result
	transport controlclient.RoundTripper
	host      func() (string, error)
	user      func() string
}

// managedSourceKey lets package tests supply the managed filesystem or registry
// through the command context, without replacing the command's policy wiring.
type managedSourceKey struct{}

// loadManaged reads the managed configuration of this platform.
func loadManaged(ctx context.Context) managed.Result {
	opts, ok := ctx.Value(managedSourceKey{}).(managed.Options)
	if !ok {
		opts = managed.Options{GOOS: runtime.GOOS}
	}
	return managed.Load(ctx, opts)
}

func runManagedLogin(ctx context.Context, f loginFlags, out, errOut io.Writer, b Build, ops loginOperations) int {
	return runManagedLoginWith(ctx, f, secrunaHome(), out, errOut, b, ops, managedDeps{
		load: loadManaged, host: os.Hostname,
		user: func() string {
			if u, err := user.Current(); err == nil {
				return u.Username
			}
			return ""
		},
	})
}

// quietTerm stands in for the terminal of a managed login: nothing is asked (every read is end of file) and what the
// wizard says goes to standard output.
type quietTerm struct{ io.Writer }

func (quietTerm) Read([]byte) (int, error) { return 0, io.EOF }

// runManagedLoginWith is secruna login --managed [--if-needed]: without a terminal, only with a trusted managed
// configuration, whose Control, label template and Guard clients it uses; it enrols with the organisation enrolment
// token and then runs the steps of an interactive login with their defaults.
func runManagedLoginWith(ctx context.Context, f loginFlags, home string, out, errOut io.Writer, b Build, ops loginOperations, m managedDeps) int {
	usage := func(text string) int {
		_, _ = fmt.Fprintf(errOut, "secruna login --managed: %s\n", text)
		return ExitUsage
	}
	if err := checkLoginFlags(f); err != nil {
		return usage(err.Error())
	}
	if f.refresh || f.label != "" || f.guard != "" || len(f.guardClients) > 0 {
		return usage("--label, --guard, --guard-clients and --refresh-keys come from the managed configuration")
	}
	if home == "" {
		return ExitUsage
	}
	if _, err := os.Stat(filepath.Join(home, "control", "device.json")); err == nil && f.ifNeeded {
		_, _ = fmt.Fprintln(out, "Already enrolled; nothing to do.")
		return ExitOK
	}
	r := m.load(ctx)
	if r.State != managed.StateTrusted {
		d, _ := managedDoctor(r)
		return usage(cmp.Or(d.Detail, "no managed configuration") + "; run secruna guard doctor")
	}
	c := r.Config
	if f.origin != "" && strings.TrimSuffix(f.origin, "/") != c.ControlURL {
		return usage("--control-url differs from the Control set by your IT department")
	}
	if c.LockSettings && (f.noTimer || f.noScanUpload) {
		return usage("--no-timer and --no-scan-upload are managed by your IT department")
	}
	host, err := m.host()
	if err != nil {
		return loginFailure(errOut)
	}
	f.origin, f.label, f.yes, f.guard = c.ControlURL, c.Label(host, m.user()), true, "skip"
	if len(c.GuardClients) > 0 {
		f.guard, f.guardClients = "apply", c.GuardClients
	}
	ops.login = func(ctx context.Context, cfg controlclient.LoginConfig) (controlclient.Device, error) {
		cfg.Transport = m.transport
		return tokenLogin(ctx, cfg, c)
	}
	ops.browse = func(context.Context, string) error { return nil }
	return loginWith(ctx, f, home, quietTerm{out}, out, errOut, b, ops)
}

// tokenRequest is the body of POST /v1/device-auth/token: the host facts of a device-code start, the token, the
// asserted user and the proof of possession of the new key.
type tokenRequest struct {
	ClientID     string                      `json:"client_id"`
	PublicKey    string                      `json:"device_public_key"`
	KeyAlg       string                      `json:"key_alg"`
	KeyStorage   string                      `json:"key_storage"`
	Label        string                      `json:"device_label"`
	OS           string                      `json:"os"`
	OSVersion    string                      `json:"os_version"`
	Arch         string                      `json:"arch"`
	Version      string                      `json:"secruna_version"`
	Clients      []controlclient.LoginClient `json:"clients"`
	Token        string                      `json:"enrolment_token"`
	AssertedUser string                      `json:"asserted_user,omitempty"`
	Proof        string                      `json:"proof"`
}

// tokenResult is the success body of the token enrolment: the poll result without a user.
type tokenResult struct {
	DeviceID   string          `json:"device_id"`
	OrgID      string          `json:"org_id"`
	OrgName    string          `json:"org_name"`
	ControlURL string          `json:"control_url"`
	Keyset     json.RawMessage `json:"keyset"`
	ServerTime string          `json:"server_time"`
}

// tokenLogin enrols the key of cfg with the organisation enrolment token of c. Errors never carry the token or the
// answer of Control.
func tokenLogin(ctx context.Context, cfg controlclient.LoginConfig, c managed.Config) (controlclient.Device, error) {
	var d controlclient.Device
	if len(cfg.Key) != ed25519.PrivateKeySize || cfg.Origin != c.ControlURL || cfg.Now == nil || !regexp.MustCompile(`^[A-Za-z0-9 ._-]{1,64}$`).MatchString(cfg.Label) {
		return d, errors.New("managed login: invalid configuration")
	}
	der, err := x509.MarshalPKIXPublicKey(cfg.Key.Public())
	if err != nil {
		return d, errors.New("managed login: invalid public key")
	}
	pub := base64.StdEncoding.EncodeToString(der)
	digest := sha256.Sum256([]byte(c.EnrolmentToken))
	proof := ed25519.Sign(cfg.Key, []byte("secruna-device-auth/v1\n"+hex.EncodeToString(digest[:])))
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	raw, status, err := controlclient.PostEnrolment(ctx, cfg.Transport, cfg.Origin+"/v1/device-auth/token", tokenRequest{
		ClientID: "secruna-cli", PublicKey: pub, KeyAlg: "ed25519", KeyStorage: cfg.KeyStorage, Label: cfg.Label, OS: cfg.OS, OSVersion: cfg.OSVersion,
		Arch: cfg.Arch, Version: cfg.Version, Clients: append([]controlclient.LoginClient{}, cfg.Clients...), Token: c.EnrolmentToken,
		AssertedUser: c.AssertedUser, Proof: base64.StdEncoding.EncodeToString(proof),
	})
	if err != nil {
		return d, errors.New("managed login: Control unreachable")
	}
	if status != 200 {
		return d, errors.New("managed login: enrolment refused")
	}
	var r tokenResult
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	id := func(s, prefix string) bool {
		return regexp.MustCompile(`^` + prefix + `_[0-7][0-9a-hjkmnp-tv-z]{25}$`).MatchString(s)
	}
	if dec.Decode(&r) != nil || dec.Decode(new(any)) != io.EOF || !id(r.DeviceID, "dev") || !id(r.OrgID, "org") || r.ControlURL != cfg.Origin ||
		r.OrgName == "" || len(r.OrgName) > 200 || strings.IndexFunc(r.OrgName, func(c rune) bool { return c < 32 || c == 127 }) >= 0 {
		return d, errors.New("managed login: invalid enrolment result")
	}
	if ks, err := sign.LoadKeySet(r.Keyset); err != nil || sign.CheckRelease(ks) != nil {
		return d, errors.New("managed login: invalid key set")
	}
	if _, err := time.Parse(time.RFC3339Nano, r.ServerTime); err != nil {
		return d, errors.New("managed login: invalid enrolment time")
	}
	// Until the person claims the device, it carries the user IT asserted.
	display := cmp.Or(c.AssertedUser, "unclaimed")
	return controlclient.Device{
		Schema: "secruna.device/v1", DeviceID: r.DeviceID, OrgID: r.OrgID, OrgName: r.OrgName, User: display, ControlURL: cfg.Origin,
		KeyStorage: cfg.KeyStorage, PublicKey: pub, Keyset: r.Keyset, Label: cfg.Label, SyncTimer: "unavailable", EnrolledAt: cfg.Now().UTC().Format(time.RFC3339Nano),
	}, nil
}

// managedDoctor is the guard doctor line of the managed configuration; false when there is none.
func managedDoctor(r managed.Result) (doctor.Result, bool) {
	switch r.State {
	case managed.StateAbsent:
		return doctor.Result{}, false
	case managed.StateTrusted:
		return doctor.Result{Status: doctor.StatusOK, Detail: "trusted: " + r.Source}, true
	case managed.StateInvalid:
		return doctor.Result{Status: doctor.StatusFail, Detail: "managed_config_invalid: " + r.Source + ": " + r.Reason, Remedy: "ask your IT department to correct the managed configuration"}, true
	case managed.StateUntrusted:
	}
	// Untrusted, and any state this version does not know: ignored and reported as untrusted.
	return doctor.Result{
		Status: doctor.StatusFail, Detail: "managed_config_untrusted: " + r.Source + ": " + r.Reason + "; it is ignored",
		Remedy: "ask your IT department to make it and its parents owned by root (SYSTEM or Administrators) and writable by nobody else",
	}, true
}

// managedLocks are the config locks of a trusted managed configuration (lock_settings); none otherwise.
func managedLocks(r managed.Result) []config.Value {
	if r.State != managed.StateTrusted {
		return nil
	}
	return config.ManagedLocks(r.Config.LockSettings)
}
