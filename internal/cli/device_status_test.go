// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/guard/doctor"
	"github.com/secruna/secruna/internal/platform/schedule"

	"github.com/secruna/secruna/internal/controlclient"
)

func TestDeviceStatusRefusesAbsentPolicy(t *testing.T) {
	for _, raw := range []string{`null`, `{}`, `{"policy":null}`, `{"policy":[]}`, `{"policy":"unknown"}`} {
		t.Run(raw, func(t *testing.T) {
			if _, err := deviceStatusJSON([]byte(raw), "missing"); err == nil {
				t.Fatal("unassessed policy was encoded as a status")
			}
		})
	}
}

func TestDeviceTimerPersistedChoices(t *testing.T) {
	home := t.TempDir()
	if got := deviceTimer(t.Context(), home); got != "not_enrolled" {
		t.Fatalf("unenrolled timer = %q", got)
	}
	for _, choice := range []string{"declined", "unavailable"} {
		device := loginDeviceFixture(t)
		device.SyncTimer = choice
		if err := controlclient.SaveDevice(t.Context(), home, device); err != nil {
			t.Fatal(err)
		}
		want := choice
		timer := deviceTimer(t.Context(), home)
		if timer != want {
			t.Fatalf("persisted %q: timer = %q, want %q", choice, timer, want)
		}
		raw, err := deviceStatusJSON([]byte(`{"policy":{"source":"local"}}`), timer)
		if err != nil {
			t.Fatal(err)
		}
		var got struct {
			Policy struct {
				Source string `json:"source"`
				Timer  string `json:"sync_timer"`
			} `json:"policy"`
			Device struct {
				Enrolled bool `json:"enrolled"`
			} `json:"device"`
		}
		if err = json.Unmarshal(raw, &got); err != nil || got.Policy.Timer != want || got.Policy.Source != "local" || !got.Device.Enrolled {
			t.Fatalf("persisted timer/status projection: %s (%v)", raw, err)
		}
	}
}

func TestLogoutStateTimerReport(t *testing.T) {
	for _, timer := range []string{"declined", "unavailable", "installed"} {
		t.Run(timer, func(t *testing.T) {
			home := t.TempDir()
			binary := filepath.Join(home, "secruna")
			if err := os.WriteFile(binary, []byte("test executable"), 0o600); err != nil {
				t.Fatal(err)
			}
			d := loginDeviceFixture(t)
			d.SyncTimer = timer
			at := time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)
			cfg := logoutStateConfig{binary: binary, at: at, schedule: schedule.Config{OS: "linux", Home: home, UserHome: home, Binary: binary}, status: doctor.Status{Policy: doctor.PolicyStatus{PolicyHash: "sha256:" + strings.Repeat("a", 64)}}}
			got, err := logoutStateWith(t.Context(), home, Build{Version: "v0.1.0"}, d, cfg)
			if err != nil {
				t.Fatal(err)
			}
			want := timer
			if timer == "installed" {
				want = "missing"
			}
			raw, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			var wire map[string]json.RawMessage
			if err = json.Unmarshal(raw, &wire); err != nil {
				t.Fatal(err)
			}
			if string(wire["sync_timer"]) != `"`+want+`"` || string(wire["logout"]) != "true" {
				t.Fatalf("logout intent/timer missing: %s", raw)
			}
			if got.ReportedAt != at.Format(time.RFC3339Nano) || got.DeviceLabel != d.Label || got.SecrunaVersion != "0.1.0" || got.Policy.PolicyHash != cfg.status.Policy.PolicyHash {
				t.Fatal("logout report facts changed")
			}
			if !got.Policy.Stale || got.Policy.LastError == nil {
				t.Fatal("unassessed bundle reported as current")
			}
			message := "unavailable"
			cfg.status.Policy.LastError = &message
			if _, err = logoutStateWith(t.Context(), home, Build{}, d, cfg); err == nil {
				t.Fatal("unavailable local policy accepted")
			}
		})
	}
}

// TestDoctorReportsMissingDeviceTimer: doctor fails when the scheduler does not know the job
// of a device whose timer was installed, and only then. The scheduler is a fake: the job of the
// host that runs the test must not decide it.
func TestDoctorReportsMissingDeviceTimer(t *testing.T) {
	for _, tc := range []struct {
		name, timer string
		loaded      bool // the scheduler knows the job
		queried     bool
		missing     bool
	}{
		{"installed", "installed", false, true, true},
		{"installed and loaded", "installed", true, true, false},
		{"declined", "declined", false, false, false},
		{"unavailable", "unavailable", false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			userHome := t.TempDir()
			home := filepath.Join(userHome, ".secruna")
			t.Setenv("HOME", userHome)
			device := loginDeviceFixture(t)
			device.SyncTimer = tc.timer
			if err := controlclient.SaveDevice(t.Context(), home, device); err != nil {
				t.Fatal(err)
			}
			queried := false
			timer := func(ctx context.Context, home string) string {
				return deviceTimerWith(ctx, home, schedule.Config{OS: "linux", Run: func(context.Context, string, ...string) error {
					queried = true
					if !tc.loaded {
						return errors.New("job not loaded")
					}
					return nil
				}})
			}
			var out, stderr bytes.Buffer
			code := ExitOK
			command := newGuardDoctorUsing(t.Context(), &out, &stderr, Build{Version: "0.1.0"}, &code, func(home string, clients []string, _ string) doctor.Options {
				return doctor.Options{Home: home, Clients: clients, Now: func() time.Time { return time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC) }, NewNonce: func() string { return "fixed" }, Policy: func(context.Context) doctor.Result { return doctor.Result{Status: doctor.StatusOK} }}
			}, timer)
			command.SetArgs([]string{})
			if err := command.Execute(); err != nil {
				t.Fatal(err)
			}
			finding := "fail sync_timer_missing: scheduled sync missing; run secruna sync --install-timer to reinstall\n"
			if strings.Contains(out.String(), finding) != tc.missing {
				t.Fatalf("timer %s: %s", tc.timer, out.String())
			}
			if tc.missing && code != ExitFindings {
				t.Fatalf("missing timer exit %d", code)
			}
			if queried != tc.queried {
				t.Fatalf("scheduler queried %t, want %t", queried, tc.queried)
			}
		})
	}
}
