// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// controlSection is the start of the section of PRIVACY.md that lists the Control requests of an enrolled device,
// as the tests below plant it.
const controlSection = "### Control destinations of an enrolled device\n\n| Command | When | Requests |\n|---|---|---|\n"

// NFR-0.1: the parser reads every Control destination of an enrolled device from PRIVACY.md, each of those commands
// is covered by the traced run (a host-table row that contacts no host for a device that is not enrolled and a
// scripted case with the same flags), and a request to a host other than the configured Control origin, or a
// request that the section does not list, is refused.
func TestControlDestinations(t *testing.T) {
	raw, err := os.ReadFile("../../../PRIVACY.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	rows, err := parsePrivacy(doc)
	if err != nil {
		t.Fatal(err)
	}
	dests, err := parseControlDestinations(doc)
	if err != nil {
		t.Fatalf("PRIVACY.md Control destinations: %v", err)
	}
	want := map[string][]string{
		"guard hook":    {"POST /v1/device/approvals", "GET /v1/device/approvals/{id}/wait", "POST /v1/device/approvals/{id}/consume"},
		"guard doctor":  {"GET /healthz", "GET /v1/device/membership"},
		"scan --upload": {"POST /v1/device/scans"},
	}
	if diff := cmp.Diff(want, dests); diff != "" {
		t.Fatalf("Control destinations (-want +got):\n%s", diff)
	}
	if err := coverControl(rows, dests); err != nil {
		t.Fatalf("the traced run does not cover the Control destinations: %v", err)
	}

	const origin = "https://example.com:8443"
	for _, tc := range []struct {
		command, method, target string
		good                    bool
	}{
		{"guard doctor", "GET", origin + "/healthz", true},
		{"guard doctor", "GET", origin + "/v1/device/membership", true},
		{"guard hook", "GET", origin + "/v1/device/approvals/a_1/wait", true},
		{"guard hook", "POST", origin + "/v1/device/approvals/a_1/consume", true},
		{"scan --upload", "POST", origin + "/v1/device/scans", true},
		// Planted undeclared hosts.
		{"guard doctor", "GET", "https://other.test:8443/healthz", false},
		{"guard doctor", "GET", "https://example.com/healthz", false},
		{"guard hook", "POST", "https://example.com.evil.test:8443/v1/device/approvals", false},
		{"scan --upload", "POST", "http://example.com:8443/v1/device/scans", false},
		// Requests the section does not list for the command.
		{"guard doctor", "POST", origin + "/v1/device/scans", false},
		{"guard doctor", "GET", origin + "/healthz/extra", false},
		{"guard hook", "GET", origin + "/v1/device/approvals/a/b/wait", false},
		{"scan --upload", "GET", origin + "/v1/device/scans", false},
		{"guard status", "GET", origin + "/healthz", false},
		{"guard doctor", "GET", "", false},
	} {
		if err := checkEnrolledRequest(dests, tc.command, origin, tc.method, tc.target); (err == nil) != tc.good {
			t.Errorf("%s %s %s: err %v, want accepted %t", tc.command, tc.method, tc.target, err, tc.good)
		}
	}
}

// Fail closed: a planted host, a missing or empty section and every malformed row are refused.
func TestControlDestinationsRefuse(t *testing.T) {
	row := func(cells string) string { return "\n" + controlSection + cells + "\n" }
	for name, doc := range map[string]string{
		"planted host":              row("| `secruna guard doctor` | always | `GET /healthz` and `collector.example.com` |"),
		"planted host and port":     row("| `secruna guard doctor` | always | `GET /healthz`, `evil.test:443` |"),
		"planted URL":               row("| `secruna guard doctor` | always | `GET https://evil.test/healthz` |"),
		"planted URL in When":       row("| `secruna guard doctor` | sends to `https://evil.test` | `GET /healthz` |"),
		"no section":                "| `secruna` | `secruna scan` | none | — | — |\n",
		"empty section":             controlSection,
		"no requests":               row("| `secruna guard doctor` | always | a health check |"),
		"invalid command":           row("| `guard doctor` | always | `GET /healthz` |"),
		"missing cell":              row("| `secruna guard doctor` | `GET /healthz` |"),
		"duplicate command":         row("| `secruna guard doctor` | always | `GET /healthz` |\n| `secruna guard doctor` | again | `GET /healthz` |"),
		"bomb":                      controlSection + strings.Repeat("x", inputLimit),
		"request without a path":    row("| `secruna guard doctor` | always | `GET healthz` |"),
		"protocol relative request": row("| `secruna guard doctor` | always | `GET //collector.example.com/v1/x` |"),
		"plain URL in When":         row("| `secruna guard doctor` | sends to https://collector.example.com | `GET /healthz` |"),
		"plain host in Requests":    row("| `secruna guard doctor` | always | `GET /healthz` via collector.example.com |"),
		"localhost code":            row("| `secruna guard doctor` | always | `GET /healthz` via `localhost:9000` |"),
		"IPv6 code":                 row("| `secruna guard doctor` | always | `GET /healthz` via `[::1]:443` |"),
		"opaque URL code":           row("| `secruna guard doctor` | always | `GET /healthz` via `http:evil.test` |"),
		"unknown code":              row("| `secruna guard doctor` | always | `GET /healthz` and `unknown` |"),
		"unclosed code":             row("| `secruna guard doctor` | always | `GET /healthz` and `unknown |"),
		"duplicate section": row("| `secruna guard doctor` | always | `GET /healthz` |") +
			"\n## Other section\n\n" + row("| `secruna guard doctor` | sends to https://collector.example.com | `GET /healthz` |"),
	} {
		t.Run(name, func(t *testing.T) {
			if dests, err := parseControlDestinations(doc); err == nil {
				t.Fatalf("accepted %v", dests)
			}
		})
	}
	// An address must be refused in either cell, whether Markdown quotes it or not.
	for _, address := range []string{"https://collector.example.com", "collector.example.com", "localhost:9000", "[::1]:443", "http:evil.test", "//collector.example.com/v1/x", "192.0.2.1:443"} {
		for _, quote := range []string{"", "`"} {
			for _, when := range []bool{false, true} {
				t.Run(fmt.Sprintf("address/%s/quoted=%t/when=%t", address, quote != "", when), func(t *testing.T) {
					cells := []string{"`secruna guard doctor`", "always", "`GET /healthz`"}
					at := 2
					if when {
						at = 1
					}
					cells[at] += " via " + quote + address + quote
					if dests, err := parseControlDestinations("\n" + row("| "+strings.Join(cells, " | ")+" |")); err == nil {
						t.Fatalf("accepted %v", dests)
					}
				})
			}
		}
	}

	// Coverage: a Control destination whose command has no host-table row, a row that lists a host for a device
	// that is not enrolled, or no scripted case with the row's flags is refused.
	rows := map[string][]string{"guard hook": nil, "guard doctor": nil, "scan": nil}
	for name, dests := range map[string]map[string][]string{
		"undocumented command": {"guard replay": {"GET /healthz"}},
		"no scripted flag":     {"scan --no-such-flag": {"POST /v1/device/scans"}},
		"no scripted case":     {"guard doctor --json": {"GET /healthz"}},
		"empty":                {},
	} {
		t.Run(name, func(t *testing.T) {
			if err := coverControl(rows, dests); err == nil {
				t.Fatal("coverage accepted")
			}
		})
	}
	t.Run("host for a device that is not enrolled", func(t *testing.T) {
		withHost := map[string][]string{"guard doctor": {"example.com"}}
		if err := coverControl(withHost, map[string][]string{"guard doctor": {"GET /healthz"}}); err == nil {
			t.Fatal("coverage accepted")
		}
	})
}

func TestControlDestinationsAtStart(t *testing.T) {
	doc := controlSection + "| `secruna guard doctor` | always | `GET /healthz` |\n"
	want := map[string][]string{"guard doctor": {"GET /healthz"}}
	for _, prefix := range []string{"", "# Privacy\n\n"} {
		got, err := parseControlDestinations(prefix + doc)
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Fatal(diff)
		}
	}
}

// checkEnrolledRequest accepts a request of an enrolled device only for a command of the Control destinations, to
// the configured origin (scheme, host and port), with a method and path that the section lists for that command;
// {name} in a listed path stands for one path segment.
func checkEnrolledRequest(dests map[string][]string, command, origin, method, target string) error {
	listed, ok := dests[command]
	if !ok {
		return errors.New("command has no Control destination")
	}
	if err := checkControlDestination(map[string][]string{command: {"configured Control origin"}}, command, origin, target); err != nil {
		return err
	}
	requested, err := url.Parse(target)
	if err != nil {
		return errors.New("unparsed target")
	}
	for _, request := range listed {
		m, path, _ := strings.Cut(request, " ")
		pattern := "^" + regexp.MustCompile(`\\\{[a-z_]+\\\}`).ReplaceAllString(regexp.QuoteMeta(path), "[^/]+") + "$"
		if m == method && regexp.MustCompile(pattern).MatchString(requested.Path) {
			return nil
		}
	}
	return errors.New("request not listed for the command")
}
