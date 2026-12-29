// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package release

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/sign"
	"github.com/secruna/secruna/tools/repo-checks/kit"
)

// TestFeedKeysOutlive400Days (ADR 0022 decision 5, SEC-18): the release gate fails
// when an embedded feed signing key expires more than 400 days after the release date, passes at exactly 400
// days, and cannot run (never passes) without a date, without a key set, with one that does not parse, or with one
// that no embedded feed-root key signed. The public test root of pkg/sign/keysets signs the fixtures. The
// subtest "this release" is the gate over this tree: the required-tests job of the release workflow runs it on the
// tagged commit, whose newest dated section of CHANGELOG.md is the release.
func TestFeedKeysOutlive400Days(t *testing.T) {
	t.Parallel()

	readFile := func(name string) string {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}

		return string(data)
	}
	read := func(name string) string { return readFile("testdata/" + name) }

	envelope := func(payload string) string {
		return `{"payloadType":"` + sign.KeySetPayloadType + `","payload":"` + base64.StdEncoding.EncodeToString([]byte(payload)) + `"}`
	}
	date := []string{"-date", "2026-12-01"}
	// The release key set is read as a file, so that a build with the tag testkeys checks it too.
	changelog, releaseKeySet := readFile("../../../CHANGELOG.md"), readFile("../../../pkg/sign/keysets/feed.dsse.json")
	releaseRoot, testRoot := readFile("../../../pkg/sign/keysets/feed-root.json"), readFile("../../../pkg/sign/keysets/testkeys/feed-root.json")

	// The fixture of 401 days with the payload of the one of 400 days: edited after signing to pass the date check.
	altered := strings.Replace(read("feed-keyset-401d.dsse.json"), payloadOf(t, read("feed-keyset-401d.dsse.json")), payloadOf(t, read("feed-keyset-400d.dsse.json")), 1)

	type gateCase struct {
		name, keySet string
		args         []string
		want         int
		out          string
	}

	run := func(root string, tc gateCase) {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var stdout, stderr bytes.Buffer
			if got := Main(t.Context(), tc.args, &stdout, &stderr, root, tc.keySet); got != tc.want {
				t.Errorf("Main = %d, want %d; stdout %q stderr %q", got, tc.want, stdout.String(), stderr.String())
			}

			if !strings.Contains(stdout.String()+stderr.String(), tc.out) {
				t.Errorf("output %q %q does not contain %q", stdout.String(), stderr.String(), tc.out)
			}
		})
	}

	run(releaseRoot, gateCase{"this release", releaseKeySet, newestRelease(changelog), kit.ExitClean, ""})
	run(releaseRoot, gateCase{"no release in the changelog", releaseKeySet, newestRelease("## [Unreleased]\n"), kit.ExitCannotRun, "-date"})
	run(releaseRoot, gateCase{"signed by another root", read("feed-keyset-400d.dsse.json"), date, kit.ExitCannotRun, "not certified"})
	run("", gateCase{"no embedded root", read("feed-keyset-400d.dsse.json"), date, kit.ExitCannotRun, "the feed-root key set"})
	run("{}", gateCase{"root not a key set", read("feed-keyset-400d.dsse.json"), date, kit.ExitCannotRun, "the feed-root key set"})

	for _, tc := range []gateCase{
		{"401 days", read("feed-keyset-401d.dsse.json"), []string{"-date", "2026-12-01"}, kit.ExitViolation, `"secruna-feed-2027a"`},
		{"400 days", read("feed-keyset-400d.dsse.json"), []string{"-date", "2026-12-01"}, kit.ExitClean, "1 feed key"},
		{"401 days, later release", read("feed-keyset-401d.dsse.json"), []string{"-date", "2026-12-02"}, kit.ExitClean, ""},
		{"no date", read("feed-keyset-401d.dsse.json"), nil, kit.ExitCannotRun, ""},
		{"bad date", read("feed-keyset-401d.dsse.json"), []string{"-date", "2026-13-01"}, kit.ExitCannotRun, ""},
		{"no embedded key set", "", []string{"-date", "2026-12-01"}, kit.ExitCannotRun, "no feed key set"},
		{"not an envelope", "{", []string{"-date", "2026-12-01"}, kit.ExitCannotRun, ""},
		{"payload not a key set", `{"payloadType":"x","payload":"e30=","signatures":[]}`, []string{"-date", "2026-12-01"}, kit.ExitCannotRun, ""},
		{"larger than 64 KiB", read("feed-keyset-400d.dsse.json") + strings.Repeat(" ", 64<<10), date, kit.ExitCannotRun, "larger than 64 KiB"},
		{"payload not base64", `{"payloadType":"` + sign.KeySetPayloadType + `","payload":"%"}`, date, kit.ExitCannotRun, "not a DSSE envelope"},
		{"payload not JSON", envelope("{"), date, kit.ExitCannotRun, "not a key set"},
		{"payload nested 40000 deep", envelope(strings.Repeat("[", 40000)), date, kit.ExitCannotRun, "not a key set"},
		{"no key", envelope(`{"keys":[]}`), date, kit.ExitCannotRun, "no key of purpose feed"},
		{"no feed key", envelope(`{"keys":[{"kid":"a","purpose":"feed-root","not_after":"2026-12-02T00:00:00.000Z"}]}`), date, kit.ExitCannotRun, "no key of purpose feed"},
		{"feed key without not_after", envelope(`{"keys":[{"kid":"a","purpose":"feed"}]}`), date, kit.ExitCannotRun, "not_after is not a timestamp"},
		{"newest release is too early", read("feed-keyset-401d.dsse.json"), newestRelease("## [Unreleased]\n\n## [0.2.0] - 2026-12-01\n\n## [0.1.0] - 2026-11-01\n"), kit.ExitViolation, "release date 2026-12-01"},
		{"release key set under another root", releaseKeySet, newestRelease(changelog), kit.ExitCannotRun, "not certified"},
		{"payload altered after signing", altered, date, kit.ExitCannotRun, "not certified"},
		{"not signed", envelope(`{"keys":[{"kid":"a","purpose":"feed","not_after":"2026-12-02T00:00:00.000Z"}]}`), date, kit.ExitCannotRun, "not a DSSE envelope"},
	} {
		run(testRoot, tc)
	}
}

// payloadOf returns the base64 text of the payload of an envelope.
func payloadOf(t *testing.T, envelope string) string {
	t.Helper()

	var env struct {
		Payload string `json:"payload"`
	}

	if err := json.Unmarshal([]byte(envelope), &env); err != nil || env.Payload == "" {
		t.Fatalf("the fixture has no payload: %v", err)
	}

	return env.Payload
}

// newestRelease returns the arguments of Main for the newest dated section of a changelog, whose order the changelog
// check asserts. Without one it returns none, and Main cannot run.
func newestRelease(changelog string) []string {
	section := regexp.MustCompile(`(?m)^## \[[0-9.]+\] - ([0-9-]+)$`).FindStringSubmatch(changelog)
	if section == nil {
		return nil
	}

	return []string{"-date", section[1]}
}
