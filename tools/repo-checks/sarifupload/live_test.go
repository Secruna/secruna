// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sarifupload

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/cli"
)

// The live run is tested against a double of GitHub. live.sh, git, jq, the
// scanner and the checker are the real ones; gh is this test binary, which
// keeps the state of the test repository in a directory and derives the
// alerts from the SARIF it receives. A push to the test repository goes to a
// bare repository on disk.
const (
	liveDouble = "live-double" // first argument that turns the test binary into a double
	liveRepo   = "acme/sarif-test"
	liveAPI    = "repos/" + liveRepo
	liveAlerts = liveAPI + "/code-scanning/alerts?tool_name=Secruna%20Scan&ref=refs/heads/main&per_page=100"
	liveRemote = "remote.git"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 3 && os.Args[1] == liveDouble {
		os.Exit(double(os.Args[2], os.Args[3], os.Args[4:]))
	}

	os.Exit(m.Run())
}

// double runs the command name with the state directory of the double.
func double(name, state string, args []string) int {
	switch name {
	case "secruna":
		return cli.Run(context.Background(), args, os.Stdout, os.Stderr, cli.Build{Version: "0.0.0-test", Commit: "unknown", Date: "unknown"})
	case "sarifupload":
		return Main(context.Background(), args, os.Stdout, os.Stderr)
	}

	gh := fakeGitHub{dir: state}
	if err := gh.load(); err != nil {
		fmt.Fprintln(os.Stderr, "gh double:", err)

		return 2
	}

	code, err := gh.serve(args, os.Stdin, os.Stdout)
	if err = errors.Join(err, gh.save()); err != nil {
		fmt.Fprintln(os.Stderr, "gh double:", err)

		return 2
	}

	return code
}

// trackedAlert is an alert with the identity GitHub keeps it under.
type trackedAlert struct {
	Hash  string
	Alert Alert
}

// fakeGitHub is the state of the test repository. Mode names the fault of the
// run, "" none. Uploads, Polls and Checks count since the start of the run.
type fakeGitHub struct {
	dir string

	Mode    string
	Alerts  []trackedAlert
	History bool // an upload was processed, in this run or an earlier one
	Uploads int
	Polls   int
	Checks  int
}

func (g *fakeGitHub) load() error {
	content, err := os.ReadFile(filepath.Join(g.dir, "state.json"))
	if err != nil {
		return err
	}

	return json.Unmarshal(content, g)
}

func (g *fakeGitHub) save() error {
	content, err := json.Marshal(g)
	if err != nil {
		return err
	}

	return os.WriteFile(filepath.Join(g.dir, "state.json"), content, 0o600)
}

// httpError answers as gh api does: the body on stdout, exit code 1.
func httpError(out io.Writer, status int, message string) (int, error) {
	_, err := fmt.Fprintf(out, `{"message":%q,"status":"%d"}`, message, status)

	return 1, err
}

// serve answers the requests of live.sh and refuses any other.
func (g *fakeGitHub) serve(args []string, in io.Reader, out io.Writer) (int, error) {
	request := strings.Join(args, " ")

	switch request {
	case "auth setup-git":
		return 0, nil
	case "api " + liveAPI + "/actions/permissions":
		g.Checks++
		enabled := g.Mode == "actions on" || g.Mode == "actions on before the second push" && g.Checks == 2
		_, err := fmt.Fprintf(out, `{"enabled":%t}`, enabled)

		return 0, err
	case "api --method POST " + liveAPI + "/code-scanning/sarifs --input - --jq .id":
		if g.Mode == "upload refused" {
			return httpError(out, 403, "Resource not accessible by personal access token")
		}

		return g.receive(in, out)
	case "api " + liveAPI + "/code-scanning/sarifs/sarif-" + strconv.Itoa(g.Uploads) + " --jq .processing_status":
		g.Polls++
		status := "complete"

		switch {
		case g.Mode == "processing failed":
			status = "failed"
		case g.Mode == "never processed", g.Polls == 1:
			status = "pending"
		}

		_, err := fmt.Fprintln(out, status)

		return 0, err
	case "api --paginate " + liveAlerts:
		return g.list(out)
	}

	return 2, fmt.Errorf("unexpected request: gh %s", request)
}

// list answers with one alert per page, each page an array of its own.
func (g *fakeGitHub) list(out io.Writer) (int, error) {
	switch {
	case g.Mode == "alerts fail", g.Mode == "alerts fail before the upload" && g.Uploads == 0:
		return httpError(out, 502, "Server Error")
	case !g.History:
		return httpError(out, 404, "no analysis found")
	}

	for _, tracked := range g.Alerts {
		page, err := json.Marshal([]Alert{tracked.Alert})
		if err != nil {
			return 2, err
		}

		if _, err := out.Write(page); err != nil {
			return 2, err
		}
	}

	return 0, nil
}

// receive processes an upload: a result with a known primaryLocationLineHash
// moves its alert, another one opens an alert, and an alert without a result
// is fixed. The commit must be the pushed one.
func (g *fakeGitHub) receive(in io.Reader, out io.Writer) (int, error) {
	var body struct {
		CommitSHA string `json:"commit_sha"`
		Ref       string `json:"ref"`
		SARIF     string `json:"sarif"`
	}

	if err := json.NewDecoder(in).Decode(&body); err != nil {
		return 2, err
	}

	pushed, err := os.ReadFile(filepath.Join(g.dir, liveRemote, "refs", "heads", "main"))
	if err != nil {
		return 2, err
	}

	if body.Ref != "refs/heads/main" || body.CommitSHA != strings.TrimSpace(string(pushed)) {
		return httpError(out, 422, "commit not found")
	}

	results, err := decodeSARIF(body.SARIF)
	if err != nil {
		return 2, err
	}

	g.Uploads++
	g.Polls, g.History = 0, true

	if g.Mode != "duplicates" {
		for i := range g.Alerts {
			g.Alerts[i].Alert.State = "fixed"
		}
	}

	for _, result := range results {
		if g.Mode == "duplicates" || g.Mode == "identity follows the line" {
			result.Hash += ":" + strconv.Itoa(result.Alert.MostRecentInstance.Location.StartLine)
		}

		if g.Mode == "duplicates" {
			result.Hash += ":" + strconv.Itoa(g.Uploads)
		}

		if g.Mode == "wrong line" {
			result.Alert.MostRecentInstance.Location.StartLine++
		}

		g.track(result)
	}

	_, err = fmt.Fprintf(out, "sarif-%d\n", g.Uploads)

	return 0, err
}

func (g *fakeGitHub) track(result trackedAlert) {
	for i, known := range g.Alerts {
		if known.Hash == result.Hash {
			result.Alert.Number = known.Alert.Number
			g.Alerts[i] = result

			return
		}
	}

	result.Alert.Number = len(g.Alerts) + 1
	g.Alerts = append(g.Alerts, result)
}

// decodeSARIF reads the results of an uploaded file: base64 of gzip of SARIF.
func decodeSARIF(text string) ([]trackedAlert, error) {
	packed, err := base64.StdEncoding.DecodeString(text)
	if err != nil {
		return nil, err
	}

	unpacked, err := gzip.NewReader(bytes.NewReader(packed))
	if err != nil {
		return nil, err
	}

	var file struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Name string `json:"name"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID       string            `json:"ruleId"`
				Fingerprints map[string]string `json:"partialFingerprints"`
				Locations    []struct {
					Physical struct {
						Artifact struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						Region struct {
							StartLine int `json:"startLine"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}

	if err := json.NewDecoder(unpacked).Decode(&file); err != nil {
		return nil, err
	}

	var results []trackedAlert

	for _, run := range file.Runs {
		for _, result := range run.Results {
			hash := result.Fingerprints["primaryLocationLineHash"]
			if hash == "" || len(result.Locations) == 0 {
				return nil, errors.New("a result has no primaryLocationLineHash or no location")
			}

			tracked := trackedAlert{Hash: hash}
			tracked.Alert.State, tracked.Alert.Rule.ID, tracked.Alert.Tool.Name = "open", result.RuleID, run.Tool.Driver.Name
			tracked.Alert.MostRecentInstance.Location.Path = result.Locations[0].Physical.Artifact.URI
			tracked.Alert.MostRecentInstance.Location.StartLine = result.Locations[0].Physical.Region.StartLine
			results = append(results, tracked)
		}
	}

	return results, nil
}

// liveSetup is a test repository without a push, and the commands of the run.
type liveSetup struct {
	dir string
	env []string
}

func newLive(t *testing.T) liveSetup {
	t.Helper()

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	live := liveSetup{dir: dir, env: []string{
		"PATH=" + filepath.Join(dir, "bin") + ":/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
		"HOME=" + filepath.Join(dir, "home"), "TMPDIR=" + dir, "GIT_CONFIG_NOSYSTEM=1",
	}}

	for _, name := range []string{"bin", "home", "tools"} {
		if err := os.Mkdir(filepath.Join(dir, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	command := func(name string) string {
		return fmt.Sprintf("exec '%s' %s %s '%s' \"$@\"\n", self, liveDouble, name, dir)
	}

	for path, script := range map[string]string{
		"bin/gh":            command("gh"),
		"bin/sleep":         "[ \"$*\" = 10 ]\n",
		"bin/seq":           "[ \"$*\" = '1 60' ] && printf '1\\n2\\n3\\n'\n", // three polls instead of 60
		"tools/sarifupload": command("sarifupload"),
		// The scanner must not see the token of the test repository.
		"tools/secruna": "[ -z \"${GH_TOKEN+set}\" ] || { echo 'the scanner sees GH_TOKEN' >&2; exit 9; }\n" + command("secruna"),
	} {
		if err := os.WriteFile(filepath.Join(dir, path), []byte("#!/bin/sh\n"+script), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	remote := filepath.Join(dir, liveRemote)
	config := fmt.Sprintf("[url %q]\n\tinsteadOf = https://github.com/%s.git\n", remote, liveRepo)

	if err := os.WriteFile(filepath.Join(dir, "home", ".gitconfig"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := exec.CommandContext(t.Context(), "git", "init", "-q", "--bare", remote)
	cmd.Env = live.env

	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}

	if err := (&fakeGitHub{dir: dir}).save(); err != nil {
		t.Fatal(err)
	}

	return live
}

// run runs live.sh from the repository root with the fault mode and returns
// its output and the state of the double after it.
func (l liveSetup) run(t *testing.T, mode string, env ...string) (string, fakeGitHub, error) {
	t.Helper()

	gh := fakeGitHub{dir: l.dir}
	if err := gh.load(); err != nil {
		t.Fatal(err)
	}

	gh.Mode, gh.Uploads, gh.Polls, gh.Checks = mode, 0, 0, 0
	if err := gh.save(); err != nil {
		t.Fatal(err)
	}

	work, err := os.MkdirTemp(l.dir, "work-")
	if err != nil {
		t.Fatal(err)
	}

	cmd := exec.CommandContext(t.Context(), "bash", "tools/repo-checks/sarifupload/live.sh",
		filepath.Join(l.dir, "tools", "secruna"), filepath.Join(l.dir, "tools", "sarifupload"), work)
	cmd.Dir = filepath.Join("..", "..", "..")
	cmd.Env = append(append([]string{}, l.env...), "TEST_REPO="+liveRepo, "GH_TOKEN=placeholder")
	cmd.Env = append(cmd.Env, env...)
	out, runErr := cmd.CombinedOutput()

	if err := gh.load(); err != nil {
		t.Fatal(err)
	}

	return string(out), gh, runErr
}

func (l liveSetup) pushed(t *testing.T) bool {
	t.Helper()

	_, err := os.Stat(filepath.Join(l.dir, liveRemote, "refs", "heads", "main"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}

	return err == nil
}

// Two nights in a row pass: the first against a repository without alerts, the
// second against the alerts the first one left. The output says which is which.
func TestLiveRunTwoNights(t *testing.T) {
	t.Parallel()

	live := newLive(t)

	for _, fresh := range []string{"yes", "no"} {
		out, gh, err := live.run(t, "")
		if err != nil {
			t.Fatalf("live.sh (started without alerts: %s): %v\n%s", fresh, err, out)
		}

		for _, want := range []string{
			"sarifupload: RESULT started-without-alerts=" + fresh + "\n",
			"sarifupload: first upload: 5 findings, 5 open alerts of Secruna Scan\n",
			"sarifupload: RESULT reupload-duplicates=no\n",
			"sarifupload: RESULT moved-line-kept-identity=yes\n",
			"sarifupload: 0 problems\n",
			"sarif-upload: upload sarif-1 is pending (attempt 1)\n",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("output lacks %q\n%s", want, out)
			}
		}

		if gh.Uploads != 3 || gh.Checks != 2 || len(gh.Alerts) != 5 {
			t.Errorf("%d uploads, %d Actions checks, %d alerts; want 3, 2 and 5", gh.Uploads, gh.Checks, len(gh.Alerts))
		}

		// The logged session is what a recorded session of testdata is made from.
		_, line, _ := strings.Cut(out, "sarif-upload: session ")
		line, _, _ = strings.Cut(line, "\n")

		path := filepath.Join(t.TempDir(), "session.json")
		if err := os.WriteFile(path, []byte(line), 0o600); err != nil {
			t.Fatal(err)
		}

		if code, stdout, stderr := runMain(t, replayArgs(path)...); code != 0 || !strings.Contains(stdout, "started-without-alerts="+fresh+"\n") {
			t.Errorf("replay of the logged session = %d\n%s%s", code, stdout, stderr)
		}
	}
}

// An unclear answer about the start is reported as such and does not decide
// the run.
func TestLiveRunUnknownStart(t *testing.T) {
	t.Parallel()

	out, _, err := newLive(t).run(t, "alerts fail before the upload")
	if err != nil || !strings.Contains(out, "sarifupload: RESULT started-without-alerts=not-assessed\n") {
		t.Errorf("err = %v, want a pass with started-without-alerts=not-assessed\n%s", err, out)
	}
}

// Negative controls of the live run: every fault ends in a failure, without a
// pass line, at the step it belongs to.
func TestLiveRunFails(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, mode  string
		env         []string
		wantOut     string
		wantPushed  bool
		wantUploads int
	}{
		{name: "no token", env: []string{"GH_TOKEN="}, wantOut: "holds no SARIF_TEST_TOKEN"},
		{name: "repository not of the form owner/name", env: []string{"TEST_REPO=acme/sarif-test/x"}, wantOut: "is not of the form owner/name"},
		{name: "GitHub Actions enabled", mode: "actions on", wantOut: "refusing to push"},
		{name: "GitHub Actions enabled during the run", mode: "actions on before the second push", wantOut: "refusing to push", wantPushed: true, wantUploads: 2},
		{name: "upload refused", mode: "upload refused", wantPushed: true},
		{name: "processing failed", mode: "processing failed", wantOut: "GitHub reports the upload sarif-1 as failed", wantPushed: true, wantUploads: 1},
		{name: "never processed", mode: "never processed", wantOut: "upload sarif-1 not processed within 10 minutes", wantPushed: true, wantUploads: 1},
		{name: "alerts not readable", mode: "alerts fail", wantPushed: true, wantUploads: 1},
		{name: "alert on the wrong line", mode: "wrong line", wantOut: "SCN-608 at .github/workflows/agent-review.yml:13 matches no expected finding", wantPushed: true, wantUploads: 3},
		{name: "duplicates", mode: "duplicates", wantOut: "RESULT reupload-duplicates=yes", wantPushed: true, wantUploads: 3},
		{name: "a moved line gets a new alert", mode: "identity follows the line", wantOut: "RESULT moved-line-kept-identity=no", wantPushed: true, wantUploads: 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			live := newLive(t)

			out, gh, err := live.run(t, tc.mode, tc.env...)

			var exit *exec.ExitError
			if !errors.As(err, &exit) {
				t.Fatalf("err = %v, want an exit code other than 0\n%s", err, out)
			}

			if !strings.Contains(out, tc.wantOut) || strings.Contains(out, "sarifupload: 0 problems") ||
				strings.Contains(out, "gh double:") || strings.Contains(out, "the scanner sees") {
				t.Errorf("want %q, no pass line and no error of a double\n%s", tc.wantOut, out)
			}

			if pushed := live.pushed(t); pushed != tc.wantPushed || gh.Uploads != tc.wantUploads {
				t.Errorf("pushed = %t, %d uploads; want %t and %d", pushed, gh.Uploads, tc.wantPushed, tc.wantUploads)
			}
		})
	}
}
