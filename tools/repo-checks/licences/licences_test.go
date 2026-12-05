// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package licences_test

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/deps"
	"github.com/secruna/secruna/tools/repo-checks/licences"
)

func TestRiverExceptionDoesNotChangeWebOrPrintedScope(t *testing.T) {
	t.Parallel()

	policy, err := licences.Load(licences.ScopeShipped)
	if err != nil {
		t.Fatal(err)
	}

	_, offences, exempted, err := licences.Evaluate([]byte(`{"MPL-2.0":[{"name":"github.com/riverqueue/river"},{"name":"acme"}]}`), policy)
	if err != nil || len(offences) != 2 || len(exempted) != 0 {
		t.Fatalf("web offences=%v exempted=%v err=%v", offences, exempted, err)
	}

	var stdout, stderr bytes.Buffer

	code := licences.Main(context.Background(), []string{"-print", "-scope", "shipped"}, &stdout, &stderr)
	if code != 0 || stdout.String() != "0BSD,Apache-2.0,BSD-2-Clause,BSD-3-Clause,ISC,MIT,PostgreSQL\n" {
		t.Fatalf("print exit=%d stdout=%s stderr=%s", code, &stdout, &stderr)
	}
}

func TestAllowedScopes(t *testing.T) {
	t.Parallel()

	shipped, err := licences.Allowed(licences.ScopeShipped)
	if err != nil {
		t.Fatalf("Allowed(shipped): %v", err)
	}

	// The first row of the table in design notes, private: tech-stack §2.6 (0BSD).
	if want := []string{"0BSD", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "MIT", "PostgreSQL"}; !slices.Equal(shipped, want) {
		t.Fatalf("shipped = %q, want %q", shipped, want)
	}

	tools, err := licences.Allowed(licences.ScopeTools)
	if err != nil {
		t.Fatalf("Allowed(tools): %v", err)
	}

	for _, id := range shipped {
		if !slices.Contains(tools, id) {
			t.Errorf("tools lacks the shipped licence %q", id)
		}
	}

	for _, copyleft := range []string{"GPL-3.0", "AGPL-3.0", "LGPL-3.0", "SSPL-1.0", "BUSL-1.1"} {
		if slices.Contains(tools, copyleft) || slices.Contains(shipped, copyleft) {
			t.Errorf("%q is on an allow-list", copyleft)
		}
	}

	if _, err := licences.Allowed("everything"); err == nil {
		t.Error("Allowed accepted an unknown scope")
	}
}

// The licences that only the web build and test tool chain uses stay in the
// scope "tools": a production package under one of them is an offence.
func TestToolChainLicencesStayOutOfTheShippedScope(t *testing.T) {
	t.Parallel()

	toolOnly := []string{"BlueOak-1.0.0", "CC-BY-4.0", "MPL-2.0", "Python-2.0"}

	shipped, err := licences.Load(licences.ScopeShipped)
	if err != nil {
		t.Fatalf("Load(shipped): %v", err)
	}

	tools, err := licences.Load(licences.ScopeTools)
	if err != nil {
		t.Fatalf("Load(tools): %v", err)
	}

	for _, id := range toolOnly {
		if slices.Contains(shipped.Allowed, id) {
			t.Errorf("%q is allowed in the shipped scope", id)
		}

		if !slices.Contains(tools.Allowed, id) {
			t.Errorf("%q is missing from the tools scope", id)
		}
	}

	report := []byte(`{"Python-2.0":[{"name":"argparse"}],"0BSD":[{"name":"tslib"}]}`)

	_, offences, exempted, err := licences.Evaluate(report, shipped)
	if err != nil {
		t.Fatalf("Evaluate(shipped): %v", err)
	}

	if want := []licences.Offence{{Licence: "Python-2.0", Package: "argparse"}}; !slices.Equal(offences, want) || len(exempted) != 0 {
		t.Errorf("shipped offences = %v exempted = %v, want %v and none", offences, exempted, want)
	}

	if _, offences, _, err = licences.Evaluate(report, tools); err != nil || len(offences) != 0 {
		t.Errorf("tools offences = %v err = %v, want none", offences, err)
	}
}

// 0BSD is a shipped licence for every Go module, not a module exception: the
// go-licenses report gate accepts it for any module, and it is on the list
// handed to go-licenses check. A tool-only licence is still refused there.
func TestZeroBSDIsAcceptedForGoModules(t *testing.T) {
	t.Parallel()

	policy, err := licences.Load(licences.ScopeShipped)
	if err != nil {
		t.Fatalf("Load(shipped): %v", err)
	}

	for _, exception := range policy.GoModules {
		if exception.Licence == "0BSD" {
			t.Errorf("0BSD is a module exception (%s), want a shipped entry", exception.Module)
		}
	}

	modules := []deps.Component{
		{Name: "example.com/zero", Licence: "0BSD"},
		{Name: "example.com/tool", Licence: "Python-2.0"},
		{Name: "example.com/bundler", Licence: "MPL-2.0"},
	}

	want := []string{
		`example.com/bundler: licence "MPL-2.0" is not on the allow-list`,
		`example.com/tool: licence "Python-2.0" is not on the allow-list`,
	}
	if got := deps.LicenceOffences(modules, policy); !slices.Equal(got, want) {
		t.Errorf("LicenceOffences = %q, want %q", got, want)
	}

	var stdout, stderr bytes.Buffer

	code := licences.Main(context.Background(), []string{"-print", "-scope", "shipped"}, &stdout, &stderr)
	printed := strings.Split(strings.TrimSpace(stdout.String()), ",")

	if code != 0 || !slices.Contains(printed, "0BSD") || slices.Contains(printed, "Python-2.0") {
		t.Errorf("print exit=%d stdout=%s stderr=%s", code, &stdout, &stderr)
	}
}

func TestEvaluate(t *testing.T) {
	t.Parallel()

	allowed := []string{"MIT", "ISC"}

	packages, offences, exempted, err := licences.Evaluate([]byte(`{
		"MIT": [{"name": "left"}, {"name": "right"}],
		"GPL-3.0": [{"name": "zeta"}, {"name": "alpha"}],
		"Unknown": [{"name": "mystery"}]
	}`), licences.Policy{Allowed: allowed})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}

	if len(exempted) != 0 {
		t.Errorf("exempted = %v, want none", exempted)
	}

	if packages != 5 {
		t.Errorf("packages = %d, want 5", packages)
	}

	want := []licences.Offence{
		{Licence: "GPL-3.0", Package: "alpha"},
		{Licence: "GPL-3.0", Package: "zeta"},
		{Licence: "Unknown", Package: "mystery"},
	}
	if !slices.Equal(offences, want) {
		t.Fatalf("offences = %v, want %v", offences, want)
	}
}

func TestEvaluateFailsClosed(t *testing.T) {
	t.Parallel()

	for name, report := range map[string]string{
		"empty object":      `{}`,
		"licence, no items": `{"MIT": []}`,
		"not JSON":          `No licenses in packages found`,
		"empty input":       ``,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if _, _, _, err := licences.Evaluate([]byte(report), licences.Policy{Allowed: []string{"MIT"}}); err == nil {
				t.Fatal("Evaluate accepted a report that proves nothing")
			}
		})
	}
}

// An exemption names one package. It never hides another package with the
// same licence string, and an exempted package is still returned, so that it
// is printed on every run.
func TestEvaluateExemptsOnlyTheNamedPackage(t *testing.T) {
	t.Parallel()

	report := []byte(`{
		"MIT": [{"name": "left"}],
		"MIT OR GPLv3": [{"name": "runtime"}, {"name": "other"}]
	}`)

	packages, offences, exempted, err := licences.Evaluate(report, licences.Policy{Allowed: []string{"MIT"}, Exempt: []string{"runtime"}})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}

	if packages != 3 {
		t.Errorf("packages = %d, want 3", packages)
	}

	if want := []licences.Offence{{Licence: "MIT OR GPLv3", Package: "other"}}; !slices.Equal(offences, want) {
		t.Errorf("offences = %v, want %v", offences, want)
	}

	if want := []licences.Offence{{Licence: "MIT OR GPLv3", Package: "runtime"}}; !slices.Equal(exempted, want) {
		t.Errorf("exempted = %v, want %v", exempted, want)
	}
}

func TestExemptionsApplyToTheToolsScopeOnly(t *testing.T) {
	t.Parallel()

	shipped, err := licences.Load(licences.ScopeShipped)
	if err != nil {
		t.Fatalf("Load(shipped): %v", err)
	}

	if len(shipped.Exempt) != 0 {
		t.Errorf("the shipped scope has exemptions: %q", shipped.Exempt)
	}

	tools, err := licences.Load(licences.ScopeTools)
	if err != nil {
		t.Fatalf("Load(tools): %v", err)
	}

	if want := []string{"cycle", "jszip", "node", "onecolor", "pako", "revalidator", "type-fest", "winreg"}; !slices.Equal(tools.Exempt, want) {
		t.Errorf("tools exemptions = %q, want %q", tools.Exempt, want)
	}
}

// A pinned exemption holds only for the exact licence string: the same package
// under another licence is an offence, and it applies in the shipped scope.
func TestPinnedExemptionHoldsForItsLicenceOnly(t *testing.T) {
	t.Parallel()

	shipped, err := licences.Load(licences.ScopeShipped)
	if err != nil {
		t.Fatalf("Load(shipped): %v", err)
	}

	want := []licences.Offence{
		{Licence: "(WTFPL OR MIT)", Package: "utf8-byte-length"},
		{Licence: "WTFPL", Package: "truncate-utf8-bytes"},
		{Licence: "WTFPL OR ISC", Package: "sanitize-filename"},
	}
	if !slices.Equal(shipped.Pinned, want) {
		t.Errorf("pinned exemptions = %v, want %v", shipped.Pinned, want)
	}

	report := []byte(`{
		"WTFPL": [{"name": "truncate-utf8-bytes"}, {"name": "other"}],
		"GPL-3.0": [{"name": "sanitize-filename"}]
	}`)

	_, offences, exempted, err := licences.Evaluate(report, shipped)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}

	if want := []licences.Offence{{Licence: "GPL-3.0", Package: "sanitize-filename"}, {Licence: "WTFPL", Package: "other"}}; !slices.Equal(offences, want) {
		t.Errorf("offences = %v, want %v", offences, want)
	}

	if want := []licences.Offence{{Licence: "WTFPL", Package: "truncate-utf8-bytes"}}; !slices.Equal(exempted, want) {
		t.Errorf("exempted = %v, want %v", exempted, want)
	}
}
