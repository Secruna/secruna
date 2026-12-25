// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/secruna/secruna/internal/controlclient"
	"github.com/secruna/secruna/internal/platform/keychain"
)

// A local file names the approval to cancel; its identifier must never change the
// target of the device-signed request.
func TestLogoutRefusesUnsafeApprovalID(t *testing.T) {
	for _, id := range []string{
		"../state", "apr_00000000000000000000000001/../../state", "apr_00000000000000000000000001?x=1",
		"apr_00000000000000000000000001#x", "apr_0000000000000000000000000l", "dev_00000000000000000000000001",
		"apr_00000000000000000000000000", "apr_8" + strings.Repeat("1", 25), "apr_" + strings.Repeat("1", 27),
	} {
		t.Run(id, func(t *testing.T) {
			home := t.TempDir()
			if err := os.MkdirAll(filepath.Join(home, "state/approvals"), 0o700); err != nil {
				t.Fatal(err)
			}
			raw := []byte(`{"request_id":"` + id + `"}`)
			if err := os.WriteFile(filepath.Join(home, "state/approvals/a.json"), raw, 0o600); err != nil {
				t.Fatal(err)
			}
			ops := logoutOperations{send: func(_ context.Context, path string, _ controlclient.Request) error {
				t.Fatalf("signed request sent to %q", path)
				return nil
			}}
			if err := logoutWith(t.Context(), home, loginDeviceFixture(t), ops); err == nil {
				t.Fatal("unsafe approval identifier accepted")
			}
		})
	}
}

// The system Control pin decides on the origin given with --control-url: another origin is refused before any
// request, and neither an enrolment nor a pending key is left behind.
func TestLoginControlURLSystemPin(t *testing.T) {
	for _, tc := range []struct {
		name, origin string
		code         int
	}{
		{"pinned", "https://control.example.com", ExitOK},
		{"other", "https://app.secruna.com", ExitInternal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newWizardFixture(t, "{code}")
			pin := filepath.Join(t.TempDir(), "control.yaml")
			if err := os.WriteFile(pin, []byte("url: https://control.example.com\norg_id: org_01jcz8p4m2n6q8r0s2t4v6w8x0\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			ops := fx.ops(t)
			enrol := ops.login
			ops.login = func(ctx context.Context, cfg controlclient.LoginConfig) (controlclient.Device, error) {
				cfg.SystemFile = pin
				return enrol(ctx, cfg)
			}
			var out, errOut bytes.Buffer
			ctx := withCaller(t.Context(), scriptedPerson(fx.term, true), false)
			code := -1
			c := newLogin(ctx, &out, &errOut, Build{Version: "0.1.0"}, &code)
			c.RunE = func(c *cobra.Command, _ []string) error {
				origin, err := c.Flags().GetString("control-url")
				code = runLoginWith(ctx, loginFlags{origin: origin, label: "laptop", guard: "skip", noTimer: true, yes: true}, fx.home, &out, &errOut, Build{Version: "0.1.0"}, ops)
				return err
			}
			c.SetArgs([]string{"--control-url", tc.origin})
			if err := c.Execute(); err != nil || code != tc.code {
				t.Fatalf("exit=%d want=%d err=%v: %s", code, tc.code, err, errOut.String())
			}
			if accepted := tc.code == ExitOK; (len(fx.requests) > 0) != accepted {
				t.Fatalf("requests=%v", fx.requests)
			}
			if tc.code == ExitOK {
				return
			}
			if _, err := os.Stat(filepath.Join(fx.home, "control/device.json")); !os.IsNotExist(err) {
				t.Fatal("refused login left an enrolment")
			}
			if _, _, err := keychain.Load(t.Context(), keychain.PurposeSync, keychain.Options{Home: fx.home, Account: keychain.AccountPending}); err == nil {
				t.Fatal("refused login left its key")
			}
		})
	}
}

func TestLoginPrintsEnrolmentLinesAndHostFacts(t *testing.T) {
	for _, tc := range []struct {
		name, policy, enrolled string
		syncCode, exit         int
	}{
		{"synced", "acme-org", "✓ Enrolled as Alice on custom-label (organisation acme). Policy acme-org fetched.\n", ExitOK, ExitOK},
		{"sync-failed", "", "✓ Enrolled as Alice on custom-label (organisation acme).\n", ExitInternal, ExitFindings},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv(keychain.EnvStorage, "file")
			device := loginDeviceFixture(t)
			device.User, device.OrgName = "Alice", "acme"
			var out bytes.Buffer
			var browsed string
			clients := []controlclient.LoginClient{{Client: "claude-code", Version: "2.1.0"}}
			ops := loginOperations{
				newKey: func() (ed25519.PrivateKey, error) { return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32)), nil },
				facts:  func(context.Context) (string, []controlclient.LoginClient) { return "14.5", clients },
				browse: func(_ context.Context, target string) error { browsed = target; return nil },
				login: func(ctx context.Context, cfg controlclient.LoginConfig) (controlclient.Device, error) {
					if cfg.OSVersion != "14.5" || !reflect.DeepEqual(cfg.Clients, clients) {
						t.Fatalf("host facts not sent: %q %v", cfg.OSVersion, cfg.Clients)
					}
					c := controlclient.Challenge{UserCode: "BCDF-GHJK", VerificationURI: "https://example.com/device", VerificationURIComplete: "https://example.com/device?user_code=BCDF-GHJK", ExpiresIn: 600}
					if err := cfg.Show(ctx, c, "0123456789ab"); err != nil {
						t.Fatal(err)
					}
					if strings.Contains(out.String(), "Enrolled") {
						t.Fatal("enrolment printed before it completed")
					}
					return device, nil
				},
				sync: func(context.Context, []string, io.Writer, io.Writer, Build) int {
					if strings.Contains(out.String(), "Enrolled") {
						t.Fatal("enrolment line printed before the foreground sync")
					}
					return tc.syncCode
				},
				policy: func(context.Context) string { return tc.policy },
			}
			code := loginWith(t.Context(), loginFlags{origin: device.ControlURL, label: device.Label, noTimer: true}, home, &bytes.Buffer{}, &out, io.Discard, Build{Version: "0.1.0"}, ops)
			want := "Open https://example.com/device and enter code  BCDF-GHJK   (expires in 10 minutes)\nKey fingerprint: 0123456789ab\n" + tc.enrolled
			if code != tc.exit || out.String() != want {
				t.Fatalf("exit %d, output:\n%s\nwant:\n%s", code, out.String(), want)
			}
			if browsed != "https://example.com/device?user_code=BCDF-GHJK" {
				t.Fatalf("browser target %q", browsed)
			}
		})
	}
}

func TestHostOSVersion(t *testing.T) {
	for _, tc := range []struct{ goos, raw, want string }{
		{"linux", "NAME=\"Debian GNU/Linux\"\nVERSION_ID=\"12\"\n", "12"},
		{"linux", "ID=ubuntu\nVERSION_ID=24.04\n", "24.04"},
		{"linux", "VERSION_ID=\"12; rm -rf\"\n", "unknown"},
		{"linux", "NAME=Arch\n", "unknown"},
		{"darwin", "<plist><dict><key>ProductName</key><string>macOS</string><key>ProductVersion</key>\n\t<string>14.5</string></dict></plist>", "14.5"},
		{"darwin", "<plist><dict><key>ProductVersion</key><string></string></dict></plist>", "unknown"},
		{"darwin", "", "unknown"},
		{"windows", "10.0.22631", "10.0.22631"},
		{"windows", "10.0 & acme", "unknown"},
		{"windows", "", "unknown"},
		{"plan9", "VERSION_ID=1\n", "unknown"},
	} {
		if got := parseOSVersion(tc.goos, []byte(tc.raw)); got != tc.want {
			t.Errorf("%s %q: %q, want %q", tc.goos, tc.raw, got, tc.want)
		}
	}
}

// Every timer value, also those a scheduler query yields, is valid in secruna.guard-status/v1; another one is not.
func TestDeviceStatusJSONSchemaTimers(t *testing.T) {
	statusHome(t)
	_, status := executeGuardStatus(t, "--json")
	for _, timer := range []string{"installed", "missing", "declined", "unavailable", "not_enrolled", "acme"} {
		raw, err := deviceStatusJSON([]byte(status), timer)
		if err != nil {
			t.Fatal(err)
		}
		if err = validateGuardStatus(raw); (err != nil) != (timer == "acme") {
			t.Errorf("timer %s: %v", timer, err)
		}
	}
}

// The help names the scheduler query that status and doctor make for an enrolled device.
func TestGuardHelpNamesSchedulerQuery(t *testing.T) {
	code := ExitOK
	for name, long := range map[string]string{
		"status": guardStatusCommand(t.Context(), io.Discard, io.Discard, Build{}, &code, logNow).Long,
		"doctor": newGuardDoctor(t.Context(), io.Discard, io.Discard, Build{}, &code).Long,
	} {
		if !strings.Contains(long, "launchctl, systemctl or schtasks") {
			t.Errorf("guard %s help does not name the scheduler query:\n%s", name, long)
		}
	}
}

// guard status --json of an enrolled device stays inside secruna.guard-status/v1.
func TestDeviceStatusJSONSchema(t *testing.T) {
	for _, timer := range []string{"", "declined", "unavailable"} {
		t.Run("timer="+timer, func(t *testing.T) {
			home := statusHome(t)
			if timer != "" {
				device := loginDeviceFixture(t)
				device.SyncTimer = timer
				if err := controlclient.SaveDevice(t.Context(), filepath.Join(home, ".secruna"), device); err != nil {
					t.Fatal(err)
				}
			}
			_, out := executeGuardStatus(t, "--json")
			if err := validateGuardStatus([]byte(out)); err != nil {
				t.Fatalf("schema: %v\n%s", err, out)
			}
			want := timer
			if want == "" {
				want = "not_enrolled"
			}
			if !strings.Contains(out, `"sync_timer": "`+want+`"`) {
				t.Fatalf("timer %q missing:\n%s", want, out)
			}
		})
	}
}
