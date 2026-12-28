// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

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
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/config"
	"github.com/secruna/secruna/internal/controlclient"
	"github.com/secruna/secruna/internal/guard/doctor"
	"github.com/secruna/secruna/internal/managed"
	"github.com/secruna/secruna/internal/platform/keychain"
)

const managedToken = "sce_0123456789ABCDEFGHJKMNPQRSTVWXYZ01234567"

// managedFS is the Linux managed configuration at /etc/secruna/managed.json: owner is the owner of the file and of
// /etc/secruna, mode the mode of the file.
type managedFS struct {
	content    string
	owner, dir int
	mode       fs.FileMode
}

func (m managedFS) Lstat(name string) (managed.Info, error) {
	switch name {
	case "/etc/secruna/managed.json":
		return managed.Info{UID: m.owner, Mode: m.mode}, nil
	case "/etc/secruna":
		return managed.Info{UID: m.dir, Mode: fs.ModeDir | 0o755}, nil
	case "/etc", "/":
		return managed.Info{UID: 0, Mode: fs.ModeDir | 0o755}, nil
	}
	return managed.Info{}, fs.ErrNotExist
}

func (m managedFS) Open(name string, _ int64) ([]byte, managed.Info, error) {
	info, err := m.Lstat(name)
	return []byte(m.content), info, err
}

// rootOwned is the fixture configuration as IT installs it: root owns the file and its directories.
func rootOwned(content string) managedFS { return managedFS{content: content, mode: 0o644} }

func managedDoc(extra string) string {
	return `{"control_url":"https://control.example.com","enrolment_token":"` + managedToken + `","device_label":"{hostname}-{user}",` +
		`"asserted_user":"alice@example.com","guard_clients":["claude-code"]` + extra + `}`
}

func loadFrom(src managed.FS) func(context.Context) managed.Result {
	return func(ctx context.Context) managed.Result {
		return managed.Load(ctx, managed.Options{GOOS: "linux", FS: src})
	}
}

// managedFixture is a home, a fake Control that answers POST /v1/device-auth/token, and the recorded effects of
// login: Control requests, the Guard clients applied, the timer and the reads of a terminal.
type managedFixture struct {
	home     string
	key      ed25519.PrivateKey
	requests []string
	bodies   []map[string]any
	guard    []string
	timer    bool
	response http.Handler
}

func newManagedFixture(t *testing.T) *managedFixture {
	t.Helper()
	t.Setenv(keychain.EnvStorage, "file")
	home := filepath.Join(t.TempDir(), ".secruna")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	return &managedFixture{home: home, key: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))}
}

// managedResult is the success body of the fake Control.
func managedResult() string {
	pins := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	return `{"device_id":"dev_01jd3m9x7k2q4w8e6r5t1y0v9z","org_id":"org_01jcz8p4m2n6q8r0s2t4v6w8x0","org_name":"acme",` +
		`"control_url":"https://control.example.com","server_time":"2026-11-22T15:00:00Z","keyset":{"schema":"secruna.keyset/v1","keys":[{"kid":"acme-bundle-1","alg":"ed25519",` +
		`"purpose":"bundle","public_key":"` + base64.StdEncoding.EncodeToString(pins) + `","not_before":"2026-01-01T00:00:00.000Z","not_after":"2027-01-01T00:00:00.000Z"}]}}`
}

func (fx *managedFixture) control() http.Handler {
	if fx.response != nil {
		return fx.response
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fx.requests = append(fx.requests, r.Method+" "+r.Host+r.URL.Path)
		var body map[string]any
		if r.URL.Path != "/v1/device-auth/token" || json.NewDecoder(r.Body).Decode(&body) != nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		fx.bodies = append(fx.bodies, body)
		der, _ := base64.StdEncoding.DecodeString(body["device_public_key"].(string))
		pub, err := x509.ParsePKIXPublicKey(der)
		sig, _ := base64.StdEncoding.DecodeString(body["proof"].(string))
		digest := sha256.Sum256([]byte(body["enrolment_token"].(string)))
		key, _ := pub.(ed25519.PublicKey)
		if err != nil || key == nil || !ed25519.Verify(key, []byte("secruna-device-auth/v1\n"+hex.EncodeToString(digest[:])), sig) || body["enrolment_token"] != managedToken {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"code":"device_auth.token_invalid"}`)
			return
		}
		_, _ = io.WriteString(w, managedResult())
	})
}

// TestManagedLoginRefusesControlFailures: a refusal, an answer that does not parse and a well-formed answer with one
// wrong member leave the device not enrolled, and standard error names the kind of failure with a fixed text.
func TestManagedLoginRefusesControlFailures(t *testing.T) {
	wrong := func(old, replacement string) string {
		body := strings.Replace(managedResult(), old, replacement, 1)
		if body == managedResult() {
			t.Fatalf("the result has no %q", old)
		}
		return body
	}
	const result = "invalid enrolment result"
	for _, tc := range []struct {
		name   string
		status int
		body   string
		say    string
	}{
		{"unauthorized", 401, `{"code":"device_auth.token_invalid"}`, "did not accept the enrolment token"},
		{"seat limit", 402, `{"code":"billing.seat_limit"}`, "no free seat"},
		{"rate limited", 429, `{"code":"rate.limited"}`, "try again later"},
		{"server error", 500, `{"code":"internal"}`, "enrolment refused"},
		{"malformed JSON", 200, `{`, "did not complete"},
		{"missing identity", 200, `{}`, result},
		{"trailing data", 200, managedResult() + ` {}`, result},
		{"oversized response", 200, `{"x":"` + strings.Repeat("a", 64<<10) + `"}`, "did not complete"},
		{"unknown member", 200, wrong(`"org_name"`, `"extra":1,"org_name"`), result},
		{"other Control", 200, wrong("https://control.example.com", "https://other.example.com"), result},
		{"malformed device id", 200, wrong("dev_0", "dev_"), result},
		{"malformed organisation id", 200, wrong("org_0", "usr_0"), result},
		{"empty organisation name", 200, wrong(`"acme"`, `""`), result},
		{"control character in the organisation name", 200, wrong(`"acme"`, `"ac\u001bme"`), result},
		{"no pinned keys", 200, wrong(`"purpose":"bundle"`, `"purpose":"other"`), "invalid key set"},
		{"malformed time", 200, wrong("2026-11-22T15:00:00Z", "yesterday"), "invalid enrolment time"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newManagedFixture(t)
			calls := 0
			fx.response = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls++
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			})
			code, out, errOut := fx.run(t, loginFlags{managed: true}, rootOwned(managedDoc("")))
			if code == ExitOK || calls != 1 || fx.enrolled() || fx.timer || len(fx.guard) != 0 {
				t.Fatalf("exit=%d, requests=%d, enrolled=%v, timer=%v, guard=%v", code, calls, fx.enrolled(), fx.timer, fx.guard)
			}
			if strings.Contains(out+errOut, managedToken) || strings.Contains(out+errOut, tc.body) {
				t.Fatal("output echoed the token or Control response")
			}
			if !strings.Contains(errOut, tc.say) {
				t.Errorf("stderr does not say %q:\n%s", tc.say, errOut)
			}
		})
	}
}

func (fx *managedFixture) run(t *testing.T, f loginFlags, src managed.FS) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	ops := loginOperations{
		newKey:  func() (ed25519.PrivateKey, error) { return fx.key, nil },
		facts:   func(context.Context) (string, []controlclient.LoginClient) { return "24.04", nil },
		install: func(context.Context, string) error { fx.timer = true; return nil },
		sync:    func(context.Context, []string, io.Writer, io.Writer, Build) int { return ExitOK },
		policy:  func(context.Context) string { return "" },
		guard:   func(_ context.Context, _ string, clients []string) error { fx.guard = clients; return nil },
		browse:  func(context.Context, string) error { t.Error("managed login opened a browser"); return nil },
		login: func(context.Context, controlclient.LoginConfig) (controlclient.Device, error) {
			t.Error("managed login used the device-code flow")
			return controlclient.Device{}, errors.New("unexpected")
		},
	}
	deps := managedDeps{
		load: loadFrom(src), transport: sendTo(fx.control()),
		host: func() (string, error) { return "laptop-7", nil }, user: func() string { return "alice" },
	}
	// No caller in the context: there is no terminal and no person.
	code := runManagedLoginWith(t.Context(), f, fx.home, &out, &errOut, Build{Version: "0.1.0"}, ops, deps)
	return code, out.String(), errOut.String()
}

func (fx *managedFixture) enrolled() bool {
	_, err := os.Stat(filepath.Join(fx.home, "control", "device.json"))
	return err == nil
}

// TestManagedLoginEnrolsWithoutQuestion is criterion 1: with a root-owned configuration and a fake Control, login
// --managed without a terminal enrols with the token and a proof of the new key, applies guard_clients, installs the
// timer and prints no question; the token is never printed.
func TestManagedLoginEnrolsWithoutQuestion(t *testing.T) {
	fx := newManagedFixture(t)
	code, out, errOut := fx.run(t, loginFlags{managed: true}, rootOwned(managedDoc("")))
	if code != ExitOK {
		t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
	if len(fx.requests) != 1 || fx.requests[0] != "POST control.example.com/v1/device-auth/token" {
		t.Fatalf("Control requests %q", fx.requests)
	}
	body := fx.bodies[0]
	if body["asserted_user"] != "alice@example.com" || body["device_label"] != "laptop-7-alice" || body["key_storage"] != "file" || body["os_version"] != "24.04" {
		t.Errorf("enrolment body %v", body)
	}
	d, err := controlclient.ReadDevice(t.Context(), fx.home)
	if err != nil || d.ControlURL != "https://control.example.com" || d.DeviceID != "dev_01jd3m9x7k2q4w8e6r5t1y0v9z" || d.User != "alice@example.com" || d.SyncTimer != "installed" {
		t.Fatalf("device %+v, %v", d, err)
	}
	if !fx.timer || len(fx.guard) != 1 || fx.guard[0] != "claude-code" {
		t.Errorf("timer %t, guard %v", fx.timer, fx.guard)
	}
	if key, _, err := keychain.Load(t.Context(), keychain.PurposeSync, keychain.Options{Home: fx.home, Account: d.DeviceID}); err != nil || !key.Equal(fx.key) {
		t.Errorf("device key not stored under the device: %v", err)
	}
	all := out + errOut
	for _, question := range []string{"[Y/n]", "Control [", "Device label [", "type this code", "?"} {
		if strings.Contains(all, question) {
			t.Errorf("output asks %q:\n%s", question, all)
		}
	}
	if strings.Contains(all, managedToken) || strings.Contains(all, managedToken[:12]) {
		t.Error("the enrolment token is printed")
	}
	if !strings.Contains(out, "Enrolled as alice@example.com on laptop-7-alice (organisation acme)") {
		t.Errorf("stdout:\n%s", out)
	}
}

// TestManagedLoginRefusesUntrustedConfig is criterion 2: the same file writable by the user, or under a directory the
// user owns, is ignored: login --managed exits 2 without network and guard doctor reports managed_config_untrusted.
func TestManagedLoginRefusesUntrustedConfig(t *testing.T) {
	for _, tc := range []struct {
		name string
		src  managedFS
	}{
		{"file writable by the user", managedFS{content: managedDoc(""), owner: 501, mode: 0o644}},
		{"file writable by everyone", managedFS{content: managedDoc(""), mode: 0o666}},
		{"parent owned by the user", managedFS{content: managedDoc(""), dir: 501, mode: 0o644}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newManagedFixture(t)
			code, _, errOut := fx.run(t, loginFlags{managed: true}, tc.src)
			if code != ExitUsage || len(fx.requests) != 0 || fx.enrolled() || !strings.Contains(errOut, "managed_config_untrusted") {
				t.Fatalf("exit %d, requests %q, enrolled %t\nstderr:\n%s", code, fx.requests, fx.enrolled(), errOut)
			}
			result, present := managedDoctor(loadFrom(tc.src)(t.Context()))
			ok := func(context.Context, doctor.Install) doctor.Result { return doctor.Result{Status: doctor.StatusOK} }
			lines := doctor.Run(t.Context(), doctor.Options{
				Home: fx.home, Version: ok, Managed: ok,
				Policy:        func(context.Context) doctor.Result { return doctor.Result{Status: doctor.StatusOK} },
				ManagedConfig: func(context.Context) (doctor.Result, bool) { return result, present },
			})
			if text := doctor.Render(lines); !present || !strings.Contains(text, "fail") || !strings.Contains(text, "managed_config_untrusted") {
				t.Errorf("guard doctor:\n%s", text)
			}
		})
	}
	// A trusted source is reported as ok; no source adds no line.
	if r, present := managedDoctor(loadFrom(rootOwned(managedDoc("")))(t.Context())); !present || r.Status != doctor.StatusOK {
		t.Errorf("trusted source: %+v %t", r, present)
	}
	if _, present := managedDoctor(managed.Result{State: managed.StateAbsent}); present {
		t.Error("absent source reported")
	}
}

// TestManagedLoginControlURL is criterion 3: --control-url other than the managed Control exits 2 before any request;
// the same origin is accepted.
func TestManagedLoginControlURL(t *testing.T) {
	fx := newManagedFixture(t)
	code, _, errOut := fx.run(t, loginFlags{managed: true, origin: "https://other.example.com"}, rootOwned(managedDoc("")))
	if code != ExitUsage || len(fx.requests) != 0 || fx.enrolled() || !strings.Contains(errOut, "IT department") {
		t.Fatalf("other Control: exit %d, requests %q\nstderr:\n%s", code, fx.requests, errOut)
	}
	if code, out, errOut := fx.run(t, loginFlags{managed: true, origin: "https://control.example.com/"}, rootOwned(managedDoc(""))); code != ExitOK {
		t.Fatalf("same Control: exit %d\n%s%s", code, out, errOut)
	}
}

func TestInteractiveLoginManagedControlRefusal(t *testing.T) {
	for _, refresh := range []bool{false, true} {
		home := t.TempDir()
		term := &scriptTerm{}
		ctx := withCaller(managedCommandContext(t, rootOwned(managedDoc(""))), scriptedPerson(term, false), false)
		var out, errOut bytes.Buffer
		code := runLoginWith(ctx, loginFlags{origin: "https://other.example.com", refresh: refresh}, home, &out, &errOut, Build{}, loginOperations{})
		if code != ExitUsage || !strings.Contains(errOut.String(), "IT department") || term.written() != "" {
			t.Fatalf("refresh %t: exit %d, stderr %q, terminal %q", refresh, code, errOut.String(), term.written())
		}
		if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
			t.Fatalf("home changed: %v %v", entries, err)
		}
	}
}

func TestInteractiveLoginManagedControl(t *testing.T) {
	for _, tc := range []struct {
		name, origin, host string
		src                managedFS
		prompt             bool
	}{
		{"managed default", "", "control.example.com", rootOwned(managedDoc("")), false},
		{"matching flag", "https://control.example.com/", "control.example.com", rootOwned(managedDoc("")), false},
		{"untrusted prompt", "", "app.secruna.com", managedFS{content: managedDoc(""), owner: 501, mode: 0o644}, true},
		{"untrusted flag", "https://app.secruna.com", "app.secruna.com", managedFS{content: managedDoc(""), owner: 501, mode: 0o644}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// With a trusted configuration, the second answer must never be read as a Control URL.
			fx := newWizardFixture(t, "{code}", "https://app.secruna.com")
			ctx := withCaller(managedCommandContext(t, tc.src), scriptedPerson(fx.term, true), false)
			var out, errOut bytes.Buffer
			code := runLoginWith(ctx, loginFlags{origin: tc.origin, label: "laptop", yes: true, guard: "skip"}, fx.home, &out, &errOut, Build{Version: "0.1.0"}, fx.ops(t))
			if code != ExitOK || strings.Contains(fx.term.written(), "Control [") != tc.prompt {
				t.Fatalf("exit %d, stderr %q, terminal %q", code, errOut.String(), fx.term.written())
			}
			if len(fx.requests) != 2 || fx.requests[0] != tc.host+"/v1/device-auth/start" || fx.requests[1] != tc.host+"/v1/device-auth/poll" {
				t.Fatalf("requests: %q", fx.requests)
			}
			if !fx.installed || !strings.Contains(fx.term.written(), "type this code") {
				t.Fatal("missing timer or typed confirmation")
			}
		})
	}
}

// TestManagedLoginIfNeeded is criterion 4: --if-needed on an enrolled device exits 0 without network and without
// reading the managed configuration; without --if-needed an enrolled device is refused; --if-needed alone is a usage
// error.
func TestManagedLoginIfNeeded(t *testing.T) {
	fx := newManagedFixture(t)
	if code, out, errOut := fx.run(t, loginFlags{managed: true}, rootOwned(managedDoc(""))); code != ExitOK {
		t.Fatalf("first enrolment: exit %d\n%s%s", code, out, errOut)
	}
	fx.requests = nil
	unreadable := managedFS{content: "not read", owner: 501}
	if code, _, errOut := fx.run(t, loginFlags{managed: true, ifNeeded: true}, unreadable); code != ExitOK || len(fx.requests) != 0 {
		t.Fatalf("--if-needed on an enrolled device: exit %d, requests %q\n%s", code, fx.requests, errOut)
	}
	if code, _, _ := fx.run(t, loginFlags{managed: true}, rootOwned(managedDoc(""))); code != ExitUsage || len(fx.requests) != 0 {
		t.Errorf("enrolled again without --if-needed: exit %d, requests %q", code, fx.requests)
	}
	var out, errOut bytes.Buffer
	if code := runLoginWith(t.Context(), loginFlags{ifNeeded: true}, fx.home, &out, &errOut, Build{Version: "0.1.0"}, loginOperations{}); code != ExitUsage {
		t.Errorf("--if-needed without --managed: exit %d", code)
	}
}

// TestManagedLockSettings is criterion 5: with lock_settings, secruna config set control.scan_upload off exits 2
// naming the IT department and leaves config.yaml as it was.
func TestManagedLockSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	m := loadFrom(rootOwned(managedDoc(`,"lock_settings":true`)))(t.Context())
	var code int
	var out, errOut bytes.Buffer
	cmd := newConfigWithStore(t.Context(), &out, &errOut, &code, func() (config.Store, error) {
		return config.Store{Path: path, Locks: managedLocks(m)}, nil
	})
	cmd.SetArgs([]string{"set", "control.scan_upload", "off"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if code != ExitUsage || !strings.Contains(errOut.String(), "IT department") {
		t.Fatalf("exit %d\nstderr: %s", code, errOut.String())
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("config.yaml written: %v", err)
	}
	// Without lock_settings, or from an untrusted source, nothing is locked.
	if locks := managedLocks(loadFrom(rootOwned(managedDoc("")))(t.Context())); locks != nil {
		t.Errorf("locks without lock_settings: %v", locks)
	}
	untrusted := managedFS{content: managedDoc(`,"lock_settings":true`), owner: 501, mode: 0o644}
	if locks := managedLocks(loadFrom(untrusted)(t.Context())); locks != nil {
		t.Errorf("locks from an untrusted source: %v", locks)
	}
}

// TestManagedLogout is criterion 7: allow_logout false exits 2 naming the IT department and keeps the enrolment;
// allow_logout absent logs out and says that the organisation's Admins are notified; no managed configuration logs out
// without the notice.
func TestManagedLogout(t *testing.T) {
	for _, tc := range []struct {
		name      string
		src       managed.FS
		code      int
		loggedOut bool
		say       string
	}{
		{"allow_logout false", rootOwned(managedDoc(`,"allow_logout":false`)), ExitUsage, false, "IT department"},
		{"allow_logout absent", rootOwned(managedDoc("")), ExitOK, true, "Admins are notified"},
		{"allow_logout true", rootOwned(managedDoc(`,"allow_logout":true`)), ExitOK, true, "Admins are notified"},
		{"untrusted allow_logout false is ignored", managedFS{content: managedDoc(`,"allow_logout":false`), owner: 501, mode: 0o644}, ExitOK, true, "Logged out."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			device := filepath.Join(home, "control", "device.json")
			statusWrite(t, device, []byte("{}"))
			terminal := false
			var out, errOut bytes.Buffer
			code := runLogoutWith(t.Context(), home, &out, &errOut, logoutDeps{
				managed: loadFrom(tc.src),
				terminal: func(context.Context, io.Writer, io.Writer) (io.ReadWriteCloser, error) {
					terminal = true
					return &scriptTerm{}, nil
				},
				logout: func(context.Context, string) error { return os.Remove(device) },
			})
			_, err := os.Stat(device)
			if code != tc.code || errors.Is(err, os.ErrNotExist) != tc.loggedOut || !strings.Contains(out.String()+errOut.String(), tc.say) {
				t.Fatalf("exit %d, logged out %t\nstdout:\n%s\nstderr:\n%s", code, errors.Is(err, os.ErrNotExist), out.String(), errOut.String())
			}
			if !tc.loggedOut && terminal {
				t.Error("a refused logout asked for the typed code")
			}
			if strings.HasPrefix(tc.name, "untrusted") && strings.Contains(out.String(), "Admins") {
				t.Error("notice without a trusted managed configuration")
			}
		})
	}
}

// managedCommandContext injects the filesystem at the production managed reader,
// leaving command constructors and their settings wiring intact.
func managedCommandContext(t *testing.T, src managed.FS) context.Context {
	t.Helper()
	return context.WithValue(t.Context(), managedSourceKey{}, managed.Options{GOOS: "linux", FS: src})
}

func TestManagedConfigCommandWiring(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		locked, organisation bool
		want                 string
	}{
		{"managed lock", true, false, "IT department"},
		{"unlocked", false, false, ""},
		{"organisation precedence", true, true, "organisation acme"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			if tc.organisation {
				home = enforcedHome(t, home, "enforced", false)
			}
			t.Setenv("SECRUNA_HOME", home)
			path := filepath.Join(home, "config.yaml")
			before := []byte("control:\n  scan_upload: on\n")
			statusWrite(t, path, before)
			ctx := managedCommandContext(t, rootOwned(managedDoc(",\"lock_settings\":"+strconv.FormatBool(tc.locked))))
			var out, errOut bytes.Buffer
			var code int
			cmd := newConfig(ctx, &out, &errOut, &code)
			cmd.SetArgs([]string{"set", "control.scan_upload", "off"})
			if err := cmd.Execute(); err != nil {
				t.Fatal(err)
			}
			after, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if tc.locked {
				if code != ExitUsage || !strings.Contains(errOut.String(), tc.want) || !bytes.Equal(before, after) {
					t.Fatalf("exit %d, stderr %q, config %q", code, errOut.String(), after)
				}
			} else if code != ExitOK || !strings.Contains(string(after), "off") {
				t.Fatalf("unlocked: exit %d, stderr %q, config %q", code, errOut.String(), after)
			}
		})
	}
}

// TestManagedLockRefusesLoginOptOuts: with lock_settings an interactive login refuses --no-timer and --no-scan-upload
// before it asks for a terminal; without the lock, or from an untrusted source, it goes on to the terminal check.
func TestManagedLockRefusesLoginOptOuts(t *testing.T) {
	locked := managedDoc(`,"lock_settings":true`)
	for _, tc := range []struct {
		name string
		src  managedFS
		args []string
		say  string
	}{
		{"timer locked", rootOwned(locked), []string{"--no-timer"}, "IT department"},
		{"uploads locked", rootOwned(locked), []string{"--no-scan-upload"}, "IT department"},
		{"locked without an opt-out", rootOwned(locked), nil, "interactive terminal"},
		{"not locked", rootOwned(managedDoc("")), []string{"--no-timer", "--no-scan-upload"}, "interactive terminal"},
		{"untrusted lock", managedFS{content: locked, owner: 501, mode: 0o644}, []string{"--no-timer"}, "interactive terminal"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("SECRUNA_HOME", home)
			ctx := withCaller(managedCommandContext(t, tc.src), scriptedPerson(&scriptTerm{}, false), false)
			var out, errOut bytes.Buffer
			var code int
			cmd := newLogin(ctx, &out, &errOut, Build{Version: "0.1.0"}, &code)
			cmd.SetArgs(append([]string{"--control-url", "https://control.example.com"}, tc.args...))
			if err := cmd.Execute(); err != nil {
				t.Fatal(err)
			}
			if code != ExitUsage || !strings.Contains(errOut.String(), tc.say) {
				t.Fatalf("exit %d, stderr %q, want %q", code, errOut.String(), tc.say)
			}
			if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
				t.Errorf("home changed: %v %v", entries, err)
			}
		})
	}
}

func TestManagedDoctorCommandWiring(t *testing.T) {
	for _, tc := range []struct {
		name   string
		src    managedFS
		status string
	}{
		{"user writable", managedFS{content: managedDoc(""), mode: 0o666}, "fail"},
		{"user owned parent", managedFS{content: managedDoc(""), dir: 501, mode: 0o644}, "fail"},
		{"trusted", rootOwned(managedDoc("")), "ok"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			statusHome(t)
			ctx := managedCommandContext(t, tc.src)
			var out, errOut bytes.Buffer
			var code int
			options := func(home string, clients []string, version string) doctor.Options {
				o := doctorOptions(home, clients, version)
				o.Now = func() time.Time { return time.Unix(0, 0) }
				o.Emit = nil
				return o
			}
			cmd := newGuardDoctorUsing(ctx, &out, &errOut, Build{}, &code, options, deviceTimer)
			cmd.SetArgs(nil)
			if err := cmd.Execute(); err != nil {
				t.Fatal(err)
			}
			found := false
			for _, line := range strings.Split(out.String(), "\n") {
				fields := strings.Fields(line)
				if len(fields) >= 4 && fields[2] == doctor.CheckManagedConfig {
					found = true
					if fields[0] != tc.status || (tc.status == "fail" && !strings.Contains(line, "managed_config_untrusted")) {
						t.Errorf("managed diagnostic: %s", line)
					}
				}
			}
			if !found || (tc.status == "fail" && code != ExitFindings) {
				t.Fatalf("exit %d, managed diagnostic present %t:\n%s", code, found, out.String())
			}
		})
	}
}

func TestManagedLogoutCommandWiring(t *testing.T) {
	home := filepath.Join(statusHome(t), ".secruna")
	device := filepath.Join(home, "control", "device.json")
	before := []byte("{}")
	statusWrite(t, device, before)
	ctx := managedCommandContext(t, rootOwned(managedDoc(`,"allow_logout":false`)))
	ctx = withCaller(ctx, scriptedPerson(&scriptTerm{}, false), false)
	var out, errOut bytes.Buffer
	var code int
	cmd := newLogout(ctx, &out, &errOut, Build{}, &code)
	cmd.SetArgs(nil)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(device)
	if code != ExitUsage || !strings.Contains(errOut.String(), "IT department") || strings.Contains(errOut.String(), "interactive terminal") || err != nil || !bytes.Equal(before, after) {
		t.Fatalf("exit %d, stderr %q, device %q, error %v", code, errOut.String(), after, err)
	}
}

// TestManagedCLITransportBoundary checks every platform's production imports.
func TestManagedCLITransportBoundary(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("CLI source files: %v", err)
	}
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, spec := range file.Imports {
			name, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			if name == "net/http" || name == "crypto/tls" || name == "net" {
				t.Errorf("%s imports %s; network transport belongs in internal/controlclient", path, name)
			}
		}
	}
}
