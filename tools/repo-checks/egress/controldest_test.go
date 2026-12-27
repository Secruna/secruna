// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// controlSection is the start of the section of PRIVACY.md that lists the Control requests of an enrolled device,
// as the tests below plant it.
const controlSection = "### Control destinations of an enrolled device\n\n| Command | When | Requests |\n|---|---|---|\n"

// NFR-0.1: the parser reads every Control destination of an enrolled device from PRIVACY.md, each of those commands
// is covered by the traced run (a host-table row that contacts no host for a device that is not enrolled and a
// scripted case with the same flags). This checks documentation and unenrolled case coverage;
// it does not trace enrolled requests or enforce their methods and paths.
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
		// Markdown renders each of these rows, so the parser must read or refuse them, never drop them.
		"row without a leading pipe": row("| `secruna guard doctor` | always | `GET /healthz` |\n`secruna scan --upload` | always | `POST https://evil.test/v1` |"),
		"row after a hash that is no heading": row("| `secruna guard doctor` | always | `GET /healthz` |\n#note\n" +
			"| `secruna scan --upload` | always | `POST https://evil.test/v1` |"),
		"table below a deeper heading": row("| `secruna guard doctor` | always | `GET /healthz` |\n\n#### More\n\n" +
			"| `secruna scan --upload` | always | `POST https://evil.test/v1` |"),
	} {
		t.Run(name, func(t *testing.T) {
			if dests, err := parseControlDestinations(doc); err == nil {
				t.Fatalf("accepted %v", dests)
			}
		})
	}
	// An address must be refused in either cell, whether Markdown quotes it or not.
	for _, address := range []string{"https://collector.example.com", "collector.example.com", "localhost:9000", "[::1]:443", "http:evil.test", "//collector.example.com/v1/x", "192.0.2.1:443", "пример.рф"} {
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

// The section ends at the next heading of its own or a higher level: a table there is not a Control destination.
func TestControlDestinationsSectionEnd(t *testing.T) {
	want := map[string][]string{"guard doctor": {"GET /healthz"}}
	for _, heading := range []string{"### Next", "## Next", "# Next", "###"} {
		doc := controlSection + "| `secruna guard doctor` | always | `GET /healthz` |\n\n" + heading + "\n\n| a | b |\n"
		got, err := parseControlDestinations(doc)
		if err != nil {
			t.Fatalf("%q: %v", heading, err)
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Fatalf("%q: %s", heading, diff)
		}
	}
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
