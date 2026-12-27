// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/internal/scan/feed/embedded"
	"github.com/secruna/secruna/pkg/canon"
	"github.com/secruna/secruna/pkg/sign"
	"github.com/secruna/secruna/pkg/sign/keysets"
)

// The tests of secruna feed (scan-engine §8.8; FR-1.14). The end-to-end tests run in every build: they
// hand the certified test keys (pkg/sign/keysets/testkeys, public halves only) and the generated test feed
// (version 4 of 2026-11-26, one entry) to the command, in place of what the build embeds. The tests of the build's
// own feed are TestFeedOfTheBuild*: with the tag testkeys that is the same test feed; without it, the
// release feed, or the development fallback (version 1 of 2026-11-01, no entries, staleness not assessed) while
// the build embeds no release key set. HOME is set per test, so
// these tests do not run in parallel; the updated feed is read from $HOME/.secruna/feed/feed.dsse.json unless a
// test sets SECRUNA_HOME.

const (
	testFeedFile = "../scan/feed/embedded/feed.gen.dsse.json"
	testKeysDir  = "../../pkg/sign/keysets/testkeys"
)

// testFeed returns the certified test feed keys and the generated test feed envelope.
func testFeed(t *testing.T) (*sign.FeedKeys, []byte) {
	t.Helper()

	read := func(name string) []byte {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}

		return data
	}

	root, err := sign.ParseKeySet(read(filepath.Join(testKeysDir, "feed-root.json")))
	if err != nil {
		t.Fatalf("test feed-root key set: %v", err)
	}

	env, err := sign.ParseEnvelope(read(filepath.Join(testKeysDir, "feed.dsse.json")))
	if err != nil {
		t.Fatalf("test feed key set: %v", err)
	}

	keys, err := sign.CertifyFeedKeys(root, env)
	if err != nil {
		t.Fatalf("CertifyFeedKeys: %v", err)
	}

	return keys, read(testFeedFile)
}

// resign returns the test feed with feed_version and published_at replaced, signed with the public test seed
// (never a vendor credential).
func resign(t *testing.T, version int, published string) string {
	t.Helper()

	return resignWith(t, func(doc map[string]any) { doc["feed_version"], doc["published_at"] = version, published })
}

// resignWith returns the test feed with edit applied to its payload, signed with the public test seed.
func resignWith(t *testing.T, edit func(doc map[string]any)) string {
	t.Helper()

	_, data := testFeed(t)

	var (
		env struct {
			Payload []byte `json:"payload"`
		}
		doc map[string]any
	)
	if err := json.Unmarshal(data, &env); err != nil || json.Unmarshal(env.Payload, &doc) != nil {
		t.Fatalf("the test feed does not decode: %v", err)
	}

	edit(doc)

	payload, err := canon.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}

	seed := sha256.Sum256([]byte("secruna-feed-TEST-ONLY-key-do-not-trust"))
	pae := fmt.Appendf(nil, "DSSEv1 %d %s %d %s", len(sign.FeedPayloadType), sign.FeedPayloadType, len(payload), payload)
	b64 := base64.StdEncoding.EncodeToString

	raw, err := json.Marshal(map[string]any{
		"payloadType": sign.FeedPayloadType, "payload": b64(payload),
		"signatures": []map[string]string{{"keyid": "secruna-feed-test", "sig": b64(ed25519.Sign(ed25519.NewKeyFromSeed(seed[:]), pae))}},
	})
	if err != nil {
		t.Fatal(err)
	}

	return string(raw)
}

// runCLI runs the command with the build's own feed.
func runCLI(t *testing.T, args ...string) (stdout, stderr string, code int) {
	t.Helper()

	var out, errs bytes.Buffer
	code = cli.Run(t.Context(), args, &out, &errs, cli.Build{Version: "0.1.0"})

	return out.String(), errs.String(), code
}

// runTestFeed runs the command with the test keys and the test feed in place of the build's.
func runTestFeed(t *testing.T, args ...string) (stdout, stderr string, code int) {
	t.Helper()

	keys, embedded := testFeed(t)

	var out, errs bytes.Buffer
	code = cli.RunWithFeed(t.Context(), args, &out, &errs, cli.Build{Version: "0.1.0"}, keys, embedded)

	return out.String(), errs.String(), code
}

func feedHome(t *testing.T, local string) {
	t.Helper()

	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("SECRUNA_HOME", "")

	if local != "" {
		putFeed(t, filepath.Join(home, ".secruna"), local)
	}
}

// putFeed writes local as the updated feed of the SECRUNA_HOME home.
func putFeed(t *testing.T, home, local string) {
	t.Helper()

	dir := filepath.Join(home, "feed")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(dir, "feed.dsse.json"), []byte(local), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestFeedStatus is criteria 1, 2 and 4 at the command: secruna feed status prints source, version, date,
// entries and staleness and exits 0. At 30 days after published_at the feed is not stale, at 31 days it is; a
// validly signed local feed of a higher version is the source "updated", one of a lower version is not, and an
// unsigned or wrongly signed one is reported as feed_invalid and never becomes the source.
func TestFeedStatus(t *testing.T) {
	embedded := func(stale string) string {
		return "source   embedded\nversion  4\ndate     2026-11-26\nentries  1\nstale    " + stale + "\n"
	}

	for _, tc := range []struct {
		name, local, today, want string
		diag                     string // the diagnostic on stderr, "" for none
	}{
		{"30 days", "", "2026-12-26", embedded("no"), ""},
		{"31 days", "", "2026-12-27", embedded("yes"), "feed_stale"},
		{
			"higher version", resign(t, 5, "2026-11-27T00:00:00.000Z"), "2026-11-27",
			"source   updated\nversion  5\ndate     2026-11-27\nentries  1\nstale    no\n", "",
		},
		{"lower version", resign(t, 3, "2026-11-20T00:00:00.000Z"), "2026-11-27", embedded("no"), ""},
		{
			"unsigned", `{"payloadType":"application/vnd.secruna.feed.v1+json","payload":"e30=","signatures":[]}`,
			"2026-11-27", embedded("no"), "feed_invalid",
		},
		{
			"wrongly signed", strings.Replace(resign(t, 9, "2026-11-27T00:00:00.000Z"), `"sig":"`, `"sig":"AAAA`, 1),
			"2026-11-27", embedded("no"), "feed_invalid",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			feedHome(t, tc.local)

			stdout, stderr, code := runTestFeed(t, "feed", "status", "--today", tc.today)
			if code != 0 || stdout != tc.want {
				t.Errorf("exit %d, stdout\n%s\nwant exit 0 and\n%s\nstderr: %s", code, stdout, tc.want, stderr)
			}

			for _, diag := range []string{"feed_stale", "feed_invalid"} {
				if got := strings.Contains(stderr, diag); got != (diag == tc.diag) {
					t.Errorf("%s on stderr: %v, want %v:\n%s", diag, got, diag == tc.diag, stderr)
				}
			}
		})
	}

	if _, _, code := runTestFeed(t, "feed", "status", "--today", "tomorrow"); code != cli.ExitUsage {
		t.Errorf("feed status --today tomorrow: exit %d, want %d", code, cli.ExitUsage)
	}
}

// TestFeedWithoutSubcommand: "secruna feed" alone, or with an unknown subcommand, is a usage error (exit 2) that
// prints nothing on stdout, so that a script never takes it for a feed status. Its help names both subcommands.
func TestFeedWithoutSubcommand(t *testing.T) {
	feedHome(t, "")

	for _, args := range [][]string{{"feed"}, {"feed", "stat"}} {
		stdout, stderr, code := runTestFeed(t, args...)
		if code != cli.ExitUsage || stdout != "" || stderr == "" {
			t.Errorf("%v: exit %d, stdout %q, stderr %q; want exit %d and a message on stderr only", args, code, stdout, stderr, cli.ExitUsage)
		}
	}

	stdout, _, code := runTestFeed(t, "feed", "--help")
	if code != cli.ExitOK || !strings.Contains(stdout, "\n  status ") || !strings.Contains(stdout, "\n  update ") {
		t.Errorf("feed --help: exit %d, stdout\n%s\nwant exit 0 and the subcommands status and update", code, stdout)
	}
}

// TestFeedReadsSecrunaHome: with SECRUNA_HOME set, the updated feed of feed status and of the scan is
// $SECRUNA_HOME/feed/feed.dsse.json and never the one below ~/.secruna. The variable only names the directory: an
// unsigned or wrongly signed feed there is feed_invalid and the embedded feed stays in use.
func TestFeedReadsSecrunaHome(t *testing.T) {
	const embedded = "source   embedded\nversion  4\n"

	for _, tc := range []struct {
		name, local, want, feed string
		invalid                 bool
	}{
		{"signed", resign(t, 5, "2026-11-27T00:00:00.000Z"), "source   updated\nversion  5\n", `"feed_version":5,`, false},
		{"absent", "", embedded, `"feed_version":4,`, false},
		{"unsigned", `{"payloadType":"application/vnd.secruna.feed.v1+json","payload":"e30=","signatures":[]}`, embedded, `"feed_version":4,`, true},
		{
			"wrongly signed", strings.Replace(resign(t, 9, "2026-11-27T00:00:00.000Z"), `"sig":"`, `"sig":"AAAA`, 1),
			embedded, `"feed_version":4,`, true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			feedHome(t, resign(t, 6, "2026-11-27T00:00:00.000Z")) // a valid, newer feed in the default place

			home := t.TempDir()
			t.Setenv("SECRUNA_HOME", home)

			if tc.local != "" {
				putFeed(t, home, tc.local)
			}

			stdout, stderr, code := runTestFeed(t, "feed", "status", "--today", "2026-11-27")
			if code != 0 || !strings.HasPrefix(stdout, tc.want) || strings.Contains(stderr, "feed_invalid") != tc.invalid {
				t.Errorf("feed status: exit %d, stdout\n%s\nwant exit 0, the prefix\n%s\nand feed_invalid %v; stderr: %s",
					code, stdout, tc.want, tc.invalid, stderr)
			}

			o := scanWithFeed(t, runTestFeed, "2026-11-27")
			if !strings.Contains(o.feed, tc.feed) || strings.Contains(o.stderr, "feed_invalid") != tc.invalid {
				t.Errorf("scan: tool.feed %s, want %s and feed_invalid %v; stderr: %s", o.feed, tc.feed, tc.invalid, o.stderr)
			}
		})
	}
}

// TestFeedOfTheBuild: secruna feed status with the feed of the build. A build without the tag testkeys has no
// verified feed: it prints the development fallback, whose staleness is never evaluated and is therefore "not
// assessed", never "no" (S4); a local feed signed with the test keys is feed_invalid there.
func TestFeedOfTheBuild(t *testing.T) {
	feedHome(t, resign(t, 5, "2026-11-27T00:00:00.000Z"))

	stdout, stderr, code := runCLI(t, "feed", "status", "--today", "2027-06-01")

	want, invalid := "source   embedded\nversion  1\ndate     2026-11-01\nentries  0\nstale    not assessed\n", true
	if rf, ok := releaseFeed(t); ok {
		// a provisioned release build embeds the owner-signed feed; the test-key feed stays invalid
		want = fmt.Sprintf("source   embedded\nversion  %d\ndate     %s\nentries  %d\nstale    yes\n", rf.Version, rf.Date, rf.Entries)
	}
	if keysets.TestKeys {
		want, invalid = "source   updated\nversion  5\ndate     2026-11-27\nentries  1\nstale    yes\n", false
	}

	if code != 0 || stdout != want || strings.Contains(stderr, "feed_invalid") != invalid {
		t.Errorf("exit %d, stdout\n%s\nwant exit 0 and\n%s\nstderr (feed_invalid expected %v):\n%s", code, stdout, want, invalid, stderr)
	}
}

type scanOutputs struct {
	feed              string // tool.feed as JSON
	staleDiag         bool
	table, md, stderr string
}

func scanWithFeed(t *testing.T, run func(*testing.T, ...string) (string, string, int), today string) scanOutputs {
	t.Helper()

	repo := filepath.Join(t.TempDir(), "repo")
	materialise(t, repo)

	out := t.TempDir()
	args := []string{"scan", "--today", today, "--fail-on", "none"}

	for format, name := range map[string]string{"json": "r.json", "md": "r.md", "table": "r.txt"} {
		args = append(args, "--output", format+"="+filepath.Join(out, name))
	}

	_, stderr, code := run(t, append(args, repo)...)
	if code != 0 {
		t.Fatalf("scan --today %s: exit %d\n%s", today, code, stderr)
	}

	outFS := os.DirFS(out)
	read := func(name string) string {
		data, err := fs.ReadFile(outFS, name)
		if err != nil {
			t.Fatal(err)
		}

		return string(data)
	}

	var res struct {
		Tool struct {
			Feed json.RawMessage `json:"feed"`
		} `json:"tool"`
		Diagnostics []struct {
			Code string `json:"code"`
		} `json:"diagnostics"`
	}
	if err := json.Unmarshal([]byte(read("r.json")), &res); err != nil {
		t.Fatalf("json output: %v", err)
	}

	var compact bytes.Buffer
	if err := json.Compact(&compact, res.Tool.Feed); err != nil {
		t.Fatalf("tool.feed: %v", err)
	}

	o := scanOutputs{feed: compact.String(), table: read("r.txt"), md: read("r.md"), stderr: stderr}
	for _, d := range res.Diagnostics {
		o.staleDiag = o.staleDiag || d.Code == "feed_stale"
	}

	return o
}

// TestScanReportsTheFeed is criteria 2, 3 and 5 at the scan: tool.feed carries the selected snapshot (the
// updated one when a validly signed local feed has a higher version); with --today 31 days after published_at,
// feed_stale is a diagnostic and the table and the Markdown report print the warning line; at 30 days they do
// not. The header of both prints the feed date.
func TestScanReportsTheFeed(t *testing.T) {
	for _, tc := range []struct {
		name, local, today, feed, date string
		stale                          bool
	}{
		{
			"30 days", "", "2026-12-26",
			`{"entries":1,"feed_version":4,"published_at":"2026-11-26T00:00:00.000Z","source":"embedded","stale":false}`, "2026-11-26", false,
		},
		{
			"31 days", "", "2026-12-27",
			`{"entries":1,"feed_version":4,"published_at":"2026-11-26T00:00:00.000Z","source":"embedded","stale":true}`, "2026-11-26", true,
		},
		{
			"updated", resign(t, 5, "2026-11-27T00:00:00.000Z"), "2026-11-27",
			`{"entries":1,"feed_version":5,"published_at":"2026-11-27T00:00:00.000Z","source":"updated","stale":false}`, "2026-11-27", false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			feedHome(t, tc.local)

			o := scanWithFeed(t, runTestFeed, tc.today)
			if o.feed != tc.feed || o.staleDiag != tc.stale {
				t.Errorf("tool.feed %s, feed_stale %v; want %s, %v", o.feed, o.staleDiag, tc.feed, tc.stale)
			}

			// The diagnostic and the warning line say the same; only the diagnostic names the scan date.
			line := "the known-bad feed was published on " + tc.date + ", more than 30 days before the scan date%s; " +
				"it is still applied, but servers listed since then are not matched."
			if got := strings.Contains(o.stderr, "feed_stale: "+fmt.Sprintf(line, " "+tc.today)); got != tc.stale {
				t.Errorf("feed_stale text on stderr %v, want %v:\n%s", got, tc.stale, o.stderr)
			}

			for name, text := range map[string]string{"table": o.table, "markdown": o.md} {
				if got := strings.Contains(strings.Join(strings.Fields(text), " "), fmt.Sprintf(line, "")); got != tc.stale {
					t.Errorf("%s: warning text %v, want %v:\n%s", name, got, tc.stale, text[:min(len(text), 500)])
				}

				header := "known-bad feed " + tc.date
				if warned := strings.Contains(text, "more than 30 days"); warned != tc.stale || !strings.Contains(text, header) {
					t.Errorf("%s: warning %v (want %v), header %q present %v:\n%s",
						name, warned, tc.stale, header, strings.Contains(text, header), text[:min(len(text), 500)])
				}
			}
		})
	}
}

// TestScanReportsTheFeedOfTheBuild: without the tag testkeys the scan runs with the development fallback.
// tool.feed carries its fixed values and no stale member; no output judges its staleness (the Markdown report
// says "not assessed", never a warning that depends on the generation time), and the table shows no feed.
func TestScanReportsTheFeedOfTheBuild(t *testing.T) {
	feedHome(t, "")

	o := scanWithFeed(t, runCLI, "2027-06-01")

	want, stale := `{"entries":0,"feed_version":1,"published_at":"2026-11-01T00:00:00.000Z","source":"embedded"}`, keysets.TestKeys
	if keysets.TestKeys {
		want = `{"entries":1,"feed_version":4,"published_at":"2026-11-26T00:00:00.000Z","source":"embedded","stale":true}`
	}

	rf, provisioned := releaseFeed(t)
	if provisioned {
		// a provisioned release build embeds the owner-signed feed: at 2027-06-01 it is stale
		want, stale = fmt.Sprintf(`{"entries":%d,"feed_version":%d,"published_at":%q,"source":"embedded","stale":true}`,
			rf.Entries, rf.Version, rf.Published), true
	}

	if o.feed != want || o.staleDiag != stale {
		t.Errorf("tool.feed %s, feed_stale %v; want %s, %v", o.feed, o.staleDiag, want, stale)
	}

	if keysets.TestKeys {
		return
	}

	if provisioned {
		for name, text := range map[string]string{"table": o.table, "markdown": o.md} {
			if !strings.Contains(text, "more than 30 days") || !strings.Contains(text, "known-bad feed "+rf.Date) {
				t.Errorf("%s: want the staleness warning and header \"known-bad feed %s\":\n%s", name, rf.Date, text[:min(len(text), 800)])
			}
		}

		return
	}

	if !strings.Contains(o.table, "known-bad feed: none") || strings.Contains(o.table, "more than 30 days") {
		t.Errorf("table: want \"known-bad feed: none\" and no staleness warning:\n%s", o.table[:min(len(o.table), 500)])
	}

	if !strings.Contains(o.md, "feed staleness: not assessed") || strings.Contains(o.md, "more than 30 days") {
		t.Errorf("markdown: want \"feed staleness: not assessed\" and no staleness warning:\n%s", o.md[:min(len(o.md), 800)])
	}

	// The Markdown title names a dated feed even when it has no entries.
	if !strings.Contains(o.md, "known-bad feed 2026-11-01") {
		t.Errorf("markdown: want header \"known-bad feed 2026-11-01\":\n%s", o.md[:min(len(o.md), 800)])
	}
}

// releaseFeedFacts are the values of the feed a provisioned release build embeds.
type releaseFeedFacts struct {
	Version, Entries int
	Published, Date  string
}

// releaseFeed reads the owner-signed feed of a provisioned release build (no tag testkeys, release key sets
// embedded). ok is false for the development fallback and for a testkeys build.
func releaseFeed(t *testing.T) (releaseFeedFacts, bool) {
	t.Helper()

	raw := embedded.Feed()
	if keysets.TestKeys || len(raw) == 0 {
		return releaseFeedFacts{}, false
	}

	var env struct {
		Payload string `json:"payload"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("embedded feed envelope: %v", err)
	}

	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		t.Fatalf("embedded feed payload: %v", err)
	}

	var p struct {
		Version   int             `json:"feed_version"`
		Published string          `json:"published_at"`
		Entries   json.RawMessage `json:"entries"`
	}
	if err := json.Unmarshal(payload, &p); err != nil || len(p.Published) < 10 {
		t.Fatalf("embedded feed payload: %v", err)
	}

	f := releaseFeedFacts{Version: p.Version, Published: p.Published, Date: p.Published[:10]}
	if err := json.Unmarshal(p.Entries, &f.Entries); err != nil {
		var list []json.RawMessage
		if err := json.Unmarshal(p.Entries, &list); err != nil {
			t.Fatalf("embedded feed entries: %v", err)
		}
		f.Entries = len(list)
	}

	return f, true
}
