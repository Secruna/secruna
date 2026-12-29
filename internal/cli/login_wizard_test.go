// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/secruna/secruna/internal/config"
	"github.com/secruna/secruna/internal/controlclient"
	"github.com/secruna/secruna/internal/guard/apply"
	"github.com/secruna/secruna/internal/guard/eventlog"
	"github.com/secruna/secruna/internal/platform/keychain"
	"github.com/secruna/secruna/internal/platform/tty"
	"github.com/secruna/secruna/pkg/event"
)

// wizardCode finds the typed confirmation code that tty.Confirm shows on the terminal.
var wizardCode = regexp.MustCompile(`type this code: ([` + tty.CodeAlphabet + `]{6})`)

// scriptTerm is the controlling terminal of a person who follows a script: each read delivers one
// line, as a terminal in canonical mode does. "{code}" types back the confirmation code shown
// last. prompts holds what was written to the terminal before each read, including the reads
// beyond the end of the script, which return end of file.
type scriptTerm struct {
	mu      sync.Mutex
	out     bytes.Buffer
	answers []string
	prompts []string
	mark    int
}

func (s *scriptTerm) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.out.Write(p)
}

func (s *scriptTerm) Read(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prompts = append(s.prompts, s.out.String()[s.mark:])
	s.mark = s.out.Len()
	if len(s.answers) == 0 {
		return 0, io.EOF
	}
	answer := s.answers[0]
	s.answers = s.answers[1:]
	if answer == "{code}" {
		answer = "NOCODE"
		if m := wizardCode.FindAllStringSubmatch(s.out.String(), -1); len(m) > 0 {
			answer = m[len(m)-1][1]
		}
	}
	return copy(p, answer+"\n"), nil
}

func (s *scriptTerm) Close() error { return nil }

// written returns everything written to the terminal.
func (s *scriptTerm) written() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.out.String()
}

// wizardTree is the process tree of a person's shell, pid 100, below the root.
type wizardTree struct{}

func (wizardTree) Process(_ context.Context, pid int) ([]string, int, error) {
	if pid != 100 {
		return nil, 0, errors.New("no such process")
	}
	return []string{"-zsh"}, 0, nil
}

// scriptedPerson is a person at an interactive terminal who answers from term; stdin false makes
// standard input not a terminal.
func scriptedPerson(term *scriptTerm, stdin bool) tty.Inputs {
	return tty.Inputs{
		StdinTerminal: stdin, StdoutTerminal: true,
		Open:      func() (io.ReadWriteCloser, error) { return term, nil },
		Getenv:    func(string) string { return "" },
		Processes: wizardTree{}, Parent: 100,
	}
}

// wizardFixture is a test home with a fake Claude Code (a script on PATH that prints its version
// and an empty settings file), the file key storage, and a fake Control behind the transport.
type wizardFixture struct {
	home, settings string
	requests       []string
	installed      bool
	browsedAt      int // the length of the terminal output when the browser confirmation was shown
	term           *scriptTerm
}

func newWizardFixture(t *testing.T, answers ...string) *wizardFixture {
	t.Helper()
	dir := statusHome(t)
	fx := &wizardFixture{home: filepath.Join(dir, ".secruna"), settings: filepath.Join(dir, ".claude", "settings.json"), browsedAt: -1, term: &scriptTerm{answers: answers}}
	statusWrite(t, fx.settings, []byte("{\n  \"model\": \"opus\"\n}\n"))
	bin := filepath.Join(dir, "bin")
	statusWrite(t, filepath.Join(bin, "claude"), []byte("#!/bin/sh\necho '2.1.327 (Claude Code)'\n"))
	if err := os.Chmod(filepath.Join(bin, "claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	t.Setenv(keychain.EnvStorage, "file")
	if err := os.MkdirAll(fx.home, 0o700); err != nil {
		t.Fatal(err)
	}
	return fx
}

// control is the fake Control: device-code start and a poll that returns the enrolment result
// for the origin that was asked.
func (fx *wizardFixture) control(t *testing.T, key ed25519.PrivateKey) http.Handler {
	pub, _ := key.Public().(ed25519.PublicKey)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fx.requests = append(fx.requests, r.Host+r.URL.Path)
		// The origin that was asked, from a fixed list: nothing of the request is echoed.
		origin := map[string]string{"app.secruna.com": "https://app.secruna.com", "control.example.com": "https://control.example.com"}[r.Host]
		switch r.URL.Path {
		case "/v1/device-auth/start":
			_, _ = io.WriteString(w, `{"device_code":"abcdefghijklmnopqrstuvwxyz0123456789","user_code":"BCDF-GHJK",`+
				`"verification_uri":"`+origin+`/device","verification_uri_complete":"`+origin+`/device?user_code=BCDF-GHJK","interval":5,"expires_in":600}`)
		case "/v1/device-auth/poll":
			_, _ = io.WriteString(w, `{"device_id":"dev_01jd3m9x7k2q4w8e6r5t1y0v9z","org_id":"org_01jcz8p4m2n6q8r0s2t4v6w8x0","org_name":"acme",`+
				`"user":{"id":"usr_01jcz8p4m2n6q8r0s2t4v6w8x1","display":"Alice"},"control_url":"`+origin+`",`+
				`"server_time":"2026-11-22T15:00:00Z","keyset":{"schema":"secruna.keyset/v1","keys":[{"kid":"acme-bundle-1","alg":"ed25519",`+
				`"purpose":"bundle","public_key":"`+base64.StdEncoding.EncodeToString(pub)+`","not_before":"2026-01-01T00:00:00.000Z","not_after":"2027-01-01T00:00:00.000Z"}]}}`)
		default:
			t.Errorf("unexpected Control request %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	})
}

// ops are the product's operations with the fakes of the fixture: the enrolment client with a
// fake Control transport and fixed clocks, the client detection and Guard installation of the
// product, a recorded timer installation and a foreground sync that succeeds.
func (fx *wizardFixture) ops(t *testing.T) loginOperations {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	b := Build{Version: "0.1.0"}
	return loginOperations{
		newKey: func() (ed25519.PrivateKey, error) { return key, nil },
		facts:  func(ctx context.Context) (string, []controlclient.LoginClient) { return hostFacts(ctx, fx.home, b) },
		detect: detectAgentClients,
		browse: func(context.Context, string) error { fx.browsedAt = len(fx.term.written()); return nil },
		login: func(ctx context.Context, cfg controlclient.LoginConfig) (controlclient.Device, error) {
			cfg.Transport = sendTo(fx.control(t, key))
			if cfg.SystemFile == "" { // never the pin of the host that runs the test
				cfg.SystemFile = filepath.Join(t.TempDir(), "control.yaml")
			}
			cfg.Now = func() time.Time { return time.Date(2026, 11, 22, 15, 0, 0, 0, time.UTC) }
			cfg.Wait = func(context.Context, time.Duration) error { return nil }
			return controlclient.Login(ctx, cfg)
		},
		install: func(context.Context, string) error { fx.installed = true; return nil },
		sync:    func(context.Context, []string, io.Writer, io.Writer, Build) int { return ExitOK },
		policy:  func(context.Context) string { return "" },
		guard: func(ctx context.Context, home string, clients []string) error {
			return wizardGuardApply(ctx, home, clients, b)
		},
	}
}

// run runs secruna login with flags as the scripted person.
func (fx *wizardFixture) run(t *testing.T, f loginFlags) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	ctx := withCaller(t.Context(), scriptedPerson(fx.term, true), false)
	code := runLoginWith(ctx, f, fx.home, &out, &errOut, Build{Version: "0.1.0"}, fx.ops(t))
	return code, out.String(), errOut.String()
}

func (fx *wizardFixture) scanUpload(t *testing.T) string {
	t.Helper()
	v, err := config.Store{Path: filepath.Join(fx.home, "config.yaml")}.Get(t.Context(), "control.scan_upload")
	if err != nil {
		t.Fatal(err)
	}
	return v.String()
}

// guardApplied reports whether Guard's hooks are in the fake Claude Code settings and the
// installation manifest exists.
func (fx *wizardFixture) guardApplied(t *testing.T) bool {
	t.Helper()
	settings, err := os.ReadFile(fx.settings)
	if err != nil {
		t.Fatal(err)
	}
	_, manifest := os.Stat(filepath.Join(fx.home, "state", "applied.json"))
	return bytes.Contains(settings, []byte(`"hooks"`)) && manifest == nil
}

// device reads device.json, checks it against its published schema and returns its choices.
func (fx *wizardFixture) device(t *testing.T) (controlclient.Device, loginChoices) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(fx.home, "control", "device.json"))
	if err != nil {
		t.Fatalf("not enrolled: %v", err)
	}
	if err := validateDeviceRecord(raw); err != nil {
		t.Fatalf("device.json against its schema: %v\n%s", err, raw)
	}
	var record struct {
		Choices *loginChoices `json:"choices"`
	}
	if err := json.Unmarshal(raw, &record); err != nil || record.Choices == nil {
		t.Fatalf("device.json has no choices: %v\n%s", err, raw)
	}
	d, err := controlclient.ReadDevice(t.Context(), fx.home)
	if err != nil {
		t.Fatal(err)
	}
	return d, *record.Choices
}

func validateDeviceRecord(doc []byte) error {
	src, err := os.ReadFile("../../docs/schemas/device-v1.schema.json")
	if err != nil {
		return err
	}
	sdoc, err := jsonschema.UnmarshalJSON(bytes.NewReader(src))
	if err != nil {
		return err
	}
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	if err := c.AddResource("file:///device-v1.schema.json", sdoc); err != nil {
		return err
	}
	sch, err := c.Compile("file:///device-v1.schema.json")
	if err != nil {
		return err
	}
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(doc))
	if err != nil {
		return err
	}
	return sch.Validate(v)
}

// TestLoginWizardAnswerPaths runs the wizard as a person who types the confirmation code and
// then the scripted answers (Control, Guard, sync, scan results; the label comes from --label):
// four times Enter accepts every default (criterion 1), "n" at the scan question writes
// control.scan_upload off (criterion 2), a self-hosted URL is used as typed and declined steps
// install nothing.
func TestLoginWizardAnswerPaths(t *testing.T) {
	for _, tc := range []struct {
		name               string
		answers            []string
		host, scan, guard  string
		applied, installed bool
	}{
		{"enter four times", []string{"{code}", "", "", "", ""}, "app.secruna.com", "on (default)", "applied", true, true},
		{"no at scan results", []string{"{code}", "", "", "", "n"}, "app.secruna.com", "off (user)", "applied", true, true},
		{"self-hosted, decline all", []string{"{code}", "https://control.example.com/", "n", "no", "N"}, "control.example.com", "off (user)", "declined", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newWizardFixture(t, tc.answers...)
			code, out, errOut := fx.run(t, loginFlags{label: "laptop-a"})
			if code != ExitOK {
				t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s\nterminal:\n%s", code, out, errOut, fx.term.written())
			}
			if len(fx.term.prompts) != len(tc.answers) {
				t.Fatalf("%d reads of the terminal, want %d; prompts: %q", len(fx.term.prompts), len(tc.answers), fx.term.prompts)
			}
			for i, want := range []string{"type this code", "Control [https://app.secruna.com]", "Install Guard for claude-code (observe mode)? [Y/n]", "Keep policy and events in sync every 5 minutes? [Y/n]", "Send each scan result from this device to acme? [Y/n]"} {
				if !strings.Contains(fx.term.prompts[i], want) {
					t.Errorf("prompt %d is %q, want it to contain %q", i, fx.term.prompts[i], want)
				}
			}
			if !slices.Contains(fx.requests, tc.host+"/v1/device-auth/poll") {
				t.Fatalf("enrolment requests %q, want them at %s", fx.requests, tc.host)
			}
			device, choices := fx.device(t)
			if device.ControlURL != "https://"+tc.host || device.OrgName != "acme" {
				t.Errorf("enrolled at %s in %s", device.ControlURL, device.OrgName)
			}
			if got := fx.scanUpload(t); got != tc.scan {
				t.Errorf("control.scan_upload is %q, want %q", got, tc.scan)
			}
			if fx.guardApplied(t) != tc.applied || fx.installed != tc.installed {
				t.Errorf("guard applied %t, timer installed %t; want %t, %t\nstderr:\n%s", fx.guardApplied(t), fx.installed, tc.applied, tc.installed, errOut)
			}
			_, policyErr := os.Stat(filepath.Join(fx.home, "policy.yaml"))
			if (policyErr == nil) != tc.applied {
				t.Errorf("user policy written %t, want %t", policyErr == nil, tc.applied)
			}
			want := loginChoices{Guard: tc.guard, GuardClients: []string{"claude-code"}, ScanUpload: strings.Fields(tc.scan)[0]}
			if diff := cmp.Diff(want, choices); diff != "" {
				t.Errorf("choices (-want +got):\n%s", diff)
			}
			if !strings.Contains(fx.term.written(), "What this device sends to acme at "+tc.host+"\n") {
				t.Errorf("no summary naming the organisation and the host:\n%s", fx.term.written())
			}
			if !strings.Contains(out, "✓ Enrolled as Alice on laptop-a (organisation acme).") {
				t.Errorf("stdout:\n%s", out)
			}
		})
	}
}

// TestLoginWizardFlagsAskNothing is criterion 3: with a flag for every step the person types
// the confirmation code and is asked nothing after the browser confirmation. The Control URL
// of the criterion, http://localhost:8080, is not an HTTPS origin and is refused with exit 2
// before anything is asked or written.
func TestLoginWizardFlagsAskNothing(t *testing.T) {
	for _, tc := range []struct {
		name    string
		flags   loginFlags
		applied bool
		scan    string
	}{
		{"every flag", loginFlags{origin: "https://control.example.com", label: "ci-test", guard: "skip", noTimer: true, noScanUpload: true, yes: true}, false, "off (user)"},
		{"yes accepts the defaults", loginFlags{origin: "https://control.example.com", label: "ci-test", yes: true}, true, "on (default)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newWizardFixture(t, "{code}")
			code, _, errOut := fx.run(t, tc.flags)
			if code != ExitOK {
				t.Fatalf("exit %d\nstderr:\n%s\nterminal:\n%s", code, errOut, fx.term.written())
			}
			if len(fx.term.prompts) != 1 || fx.browsedAt < 0 {
				t.Fatalf("terminal read %d times (browser shown: %t), want once for the code; prompts: %q", len(fx.term.prompts), fx.browsedAt >= 0, fx.term.prompts)
			}
			if after := fx.term.written()[fx.browsedAt:]; strings.Contains(after, "?") || strings.Contains(after, "]:") {
				t.Errorf("a question after the browser confirmation:\n%s", after)
			}
			if fx.guardApplied(t) != tc.applied || fx.installed != !tc.flags.noTimer || fx.scanUpload(t) != tc.scan {
				t.Errorf("applied %t, timer %t, scan upload %q", fx.guardApplied(t), fx.installed, fx.scanUpload(t))
			}
			fx.device(t)
		})
	}

	t.Run("criterion command", func(t *testing.T) {
		fx := newWizardFixture(t, "{code}")
		t.Setenv("SECRUNA_HOME", fx.home)
		var out, errOut bytes.Buffer
		ctx := withCaller(t.Context(), scriptedPerson(fx.term, true), false)
		code := Run(ctx, []string{"login", "--control-url", "http://localhost:8080", "--label", "ci-test", "--guard", "skip", "--no-timer", "--no-scan-upload", "--yes"}, &out, &errOut, Build{Version: "0.1.0"})
		if code != ExitUsage || !strings.Contains(errOut.String(), "HTTPS origin") {
			t.Fatalf("exit %d, stderr %q; want 2 and the HTTPS refusal", code, errOut.String())
		}
		if len(fx.term.prompts) != 0 || fx.term.written() != "" {
			t.Errorf("the terminal was used: %q", fx.term.written())
		}
		if entries, err := os.ReadDir(fx.home); err != nil || len(entries) != 0 {
			t.Errorf("home changed: %v %v", entries, err)
		}
	})
}

// TestLoginWizardFlagValues: an unknown --guard value, an unknown client and a Control URL that
// is not an HTTPS origin, given or typed, exit 2 and enrol nothing.
func TestLoginWizardFlagValues(t *testing.T) {
	for _, tc := range []struct {
		name    string
		flags   loginFlags
		answers []string
	}{
		{"guard value", loginFlags{origin: "https://control.example.com", label: "a", guard: "maybe"}, nil},
		{"guard client", loginFlags{origin: "https://control.example.com", label: "a", guardClients: []string{"vim"}}, nil},
		{"control path", loginFlags{origin: "https://control.example.com/x", label: "a"}, nil},
		{"typed http", loginFlags{label: "a"}, []string{"{code}", "http://control.example.com"}},
		{"typed garbage", loginFlags{label: "a"}, []string{"{code}", "control example"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newWizardFixture(t, tc.answers...)
			if code, _, errOut := fx.run(t, tc.flags); code != ExitUsage {
				t.Fatalf("exit %d, stderr %q; want 2", code, errOut)
			}
			if len(fx.requests) != 0 {
				t.Errorf("Control was contacted: %q", fx.requests)
			}
			if _, err := os.Stat(filepath.Join(fx.home, "control", "device.json")); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("device.json: %v", err)
			}
		})
	}
}

// TestLoginWizardAsksControlAgain: a typed Control URL that is not an HTTPS origin is asked again, at most
// three times in all; then login exits 2 and nothing was enrolled or sent.
func TestLoginWizardAsksControlAgain(t *testing.T) {
	for _, tc := range []struct {
		name    string
		answers []string
		code    int
	}{
		{"corrected", []string{"{code}", "http://control.example.com", "https://control.example.com"}, ExitOK},
		{"enter after a refusal", []string{"{code}", "control example", "https://control.example.com/x", ""}, ExitOK},
		{"three refusals", []string{"{code}", "a", "b", "c", "https://control.example.com"}, ExitUsage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newWizardFixture(t, tc.answers...)
			code, _, errOut := fx.run(t, loginFlags{label: "laptop-a", guard: "skip", noTimer: true, noScanUpload: true})
			if code != tc.code {
				t.Fatalf("exit %d, want %d; stderr %q", code, tc.code, errOut)
			}
			if tc.code == ExitOK {
				fx.device(t)
				return
			}
			if len(fx.term.prompts) != 4 || len(fx.requests) != 0 || !strings.Contains(errOut, "HTTPS origin") {
				t.Errorf("%d reads, requests %q, stderr %q", len(fx.term.prompts), fx.requests, errOut)
			}
			if _, err := os.Stat(filepath.Join(fx.home, "control", "device.json")); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("device.json: %v", err)
			}
		})
	}
}

// TestLoginWizardHostileAnswers: whatever is typed, step 1 yields an HTTPS origin or an error, and a yes/no
// question accepts nothing but Enter, y and yes.
func TestLoginWizardHostileAnswers(t *testing.T) {
	for _, answer := range []string{
		"\x00", "\x1b[A", "yes please", "yy", "\u202ey", "\xff\xfe", "https://", "https://a b", "https://alice@control.example.com",
		"https://control.example.com?", "https://control.example.com#x", "https://control.example.com//", "https://contr\u043el.example.com",
		"javascript:alert(1)", strings.Repeat("y", 66), "https://" + strings.Repeat("a", 2050), strings.Repeat("\x00", 4096),
	} {
		term := struct {
			io.Reader
			io.Writer
		}{strings.NewReader(answer + "\n"), io.Discard}
		if got, err := askControl(term); err == nil {
			t.Errorf("askControl(%.40q) accepted %.40q", answer, got)
		}
		term.Reader = strings.NewReader(answer + "\n")
		if askYes(term, "Send?") {
			t.Errorf("askYes accepted %.40q", answer)
		}
	}
}

// TestLoginConfirmationLink: before the browser opens, the terminal shows the confirmation link with the issued
// code filled in and a QR code that decodes to the same link; standard output keeps the plain URL and the code.
func TestLoginConfirmationLink(t *testing.T) {
	for _, origin := range []string{"https://app.secruna.com", "https://control.example.com"} {
		t.Run(origin, func(t *testing.T) {
			fx := newWizardFixture(t, "{code}")
			code, out, errOut := fx.run(t, loginFlags{origin: origin, label: "laptop-a", guard: "skip", noTimer: true, noScanUpload: true, yes: true})
			if code != ExitOK || fx.browsedAt < 0 {
				t.Fatalf("exit %d, browser shown %t; stderr %q", code, fx.browsedAt >= 0, errOut)
			}
			shown, link := fx.term.written()[:fx.browsedAt], origin+"/device?user_code=BCDF-GHJK"
			if !strings.Contains(shown, link+"\n") {
				t.Errorf("no confirmation link before the browser opened:\n%s", shown)
			}
			if got := readQR(t, shown); got != link {
				t.Errorf("the QR code decodes to %q, want %q", got, link)
			}
			if !strings.Contains(out, "Open "+origin+"/device and enter code  BCDF-GHJK ") {
				t.Errorf("no plain URL and code:\n%s", out)
			}
		})
	}
}

// TestLoginQRSizes: every length up to the capacity decodes to the text that was encoded; a longer text has no QR
// code instead of a truncated one.
func TestLoginQRSizes(t *testing.T) {
	for _, n := range []int{1, 52, 53, 54, 77, 78, 79, 105, 106} {
		text := strings.Repeat("https://a.test/\xff\x00", 8)[:n]
		if got := readQR(t, qrText(text)); got != text {
			t.Errorf("%d bytes decode to %q, want %q", n, got, text)
		}
	}
	for _, n := range []int{107, 300, 2100} {
		if got := qrText(strings.Repeat("a", n)); got != "" {
			t.Errorf("%d bytes give a QR code:\n%s", n, got)
		}
	}
}

// readQR finds the QR code in terminal output and decodes it as ISO/IEC 18004 describes for one block at level L
// with mask 0: it checks the quiet zone, both copies of the format information and the error-correction codewords.
func readQR(t *testing.T, screen string) string {
	t.Helper()
	var rows [][]bool
	for line := range strings.Lines(screen) {
		cells, ok := strings.CutPrefix(line, "\x1b[38;5;16;48;5;231m") // black on white, whatever the theme
		if !ok {
			continue
		}
		cells, ok = strings.CutSuffix(cells, "\x1b[0m\n")
		if !ok {
			t.Fatalf("the colours are not reset: %q", line)
		}
		var top, bottom []bool
		for _, r := range cells {
			if !strings.ContainsRune(" ▀▄█", r) {
				t.Fatalf("unexpected character %q", r)
			}
			top, bottom = append(top, r == '▀' || r == '█'), append(bottom, r == '▄' || r == '█')
		}
		rows = append(rows, top, bottom)
	}
	if len(rows) == 0 {
		t.Fatalf("no QR code in %q", screen)
	}
	const quiet = 4
	size := len(rows[0]) - 2*quiet
	ecc := map[int]int{29: 15, 33: 20, 37: 26}[size] // error-correction codewords of versions 3 to 5
	if ecc == 0 || len(rows) != size+2*quiet+1 {
		t.Fatalf("QR code of %d columns and %d rows", len(rows[0]), len(rows))
	}
	for r, row := range rows {
		for c, dark := range row {
			if dark && (min(r, c) < quiet || max(r, c) >= size+quiet) {
				t.Fatalf("dark module %d,%d in the quiet zone", r, c)
			}
		}
	}
	at := func(r, c int) bool { return rows[r+quiet][c+quiet] }

	// The format information of level L with mask 0, most significant bit first, in both places.
	upper := [][2]int{{8, 0}, {8, 1}, {8, 2}, {8, 3}, {8, 4}, {8, 5}, {8, 7}, {8, 8}, {7, 8}, {5, 8}, {4, 8}, {3, 8}, {2, 8}, {1, 8}, {0, 8}}
	for i, want := range "111011111000100" {
		other := [2]int{size - 1 - i, 8}
		if i > 6 {
			other = [2]int{8, size - 15 + i}
		}
		if at(upper[i][0], upper[i][1]) != (want == '1') || at(other[0], other[1]) != (want == '1') {
			t.Fatalf("format information bit %d is wrong", i)
		}
	}

	reserved := func(r, c int) bool {
		return r < 9 && c < 9 || r < 9 && c >= size-8 || r >= size-8 && c < 9 || r == 6 || c == 6 ||
			r >= size-9 && r < size-4 && c >= size-9 && c < size-4
	}
	var words []byte
	bits, up := 0, true
	for right := size - 1; right > 0; right -= 2 {
		if right == 6 { // the vertical timing pattern is not part of a column pair
			right--
		}
		for i := range size {
			r := i
			if up {
				r = size - 1 - i
			}
			for _, c := range []int{right, right - 1} {
				if reserved(r, c) {
					continue
				}
				if bits%8 == 0 {
					words = append(words, 0)
				}
				if at(r, c) != ((r+c)%2 == 0) {
					words[bits/8] |= 0x80 >> (bits % 8)
				}
				bits++
			}
		}
		up = !up
	}
	words = words[:bits/8] // seven remainder bits

	// A codeword sequence is valid when its polynomial is zero at the first powers of the generator 2.
	times := func(a, b byte) byte {
		p := 0
		for i := range 8 {
			if b>>i&1 == 1 {
				p ^= int(a) << i
			}
		}
		for i := 14; i > 7; i-- {
			if p>>i&1 == 1 {
				p ^= 0x11d << (i - 8)
			}
		}
		return byte(p)
	}
	root := byte(1)
	for i := range ecc {
		var sum byte
		for _, w := range words {
			sum = times(sum, root) ^ w
		}
		if sum != 0 {
			t.Fatalf("error-correction syndrome %d is %#x", i, sum)
		}
		root = times(root, 2)
	}
	n := int(words[0]&15)<<4 | int(words[1]>>4)
	if words[0]>>4 != 4 || n+2 > len(words)-ecc {
		t.Fatalf("mode %d, length %d", words[0]>>4, n)
	}
	text := make([]byte, n)
	for i := range text {
		text[i] = words[i+1]<<4 | words[i+2]>>4
	}
	return string(text)
}

// TestLoginWizardWithoutTerminal is criterion 4: with standard input not a terminal, login exits
// 2 with the refusal and writes nothing, whatever the flags.
func TestLoginWizardWithoutTerminal(t *testing.T) {
	fx := newWizardFixture(t, "{code}")
	t.Setenv("SECRUNA_HOME", fx.home)
	for _, args := range [][]string{
		{"login", "--control-url", "https://control.example.com", "--label", "ci-test", "--guard", "skip", "--no-timer", "--no-scan-upload", "--yes"},
		{"login", "--yes", "--guard", "apply", "--guard-clients", "claude-code"},
	} {
		var out, errOut bytes.Buffer
		code := Run(withCaller(t.Context(), scriptedPerson(fx.term, false), false), args, &out, &errOut, Build{Version: "0.1.0"})
		if code != ExitUsage || !strings.Contains(errOut.String(), "must be run by a person in an interactive terminal") {
			t.Fatalf("%v: exit %d, stderr %q", args, code, errOut.String())
		}
	}
	if entries, err := os.ReadDir(fx.home); err != nil || len(entries) != 0 {
		t.Errorf("home changed: %v %v", entries, err)
	}
}

// TestLoginWizardYesNeedsTypedCode is criterion 5: --yes accepts steps 4 to 6 only; a person who
// does not type the code back is refused before any key is made or Control is contacted.
func TestLoginWizardYesNeedsTypedCode(t *testing.T) {
	for _, typed := range []string{"y", "", "BCDFGH"} {
		t.Run(strconv.Quote(typed), func(t *testing.T) {
			fx := newWizardFixture(t, typed)
			code, _, _ := fx.run(t, loginFlags{origin: "https://control.example.com", label: "ci-test", guard: "apply", yes: true})
			if code != ExitUsage {
				t.Fatalf("exit %d, want 2", code)
			}
			if len(fx.requests) != 0 || fx.installed || fx.guardApplied(t) {
				t.Errorf("requests %q, timer %t, guard %t", fx.requests, fx.installed, fx.guardApplied(t))
			}
			if entries, err := os.ReadDir(fx.home); err != nil || len(entries) != 0 {
				t.Errorf("home changed: %v %v", entries, err)
			}
		})
	}
}

// TestLoginSummaryGolden: the summary of ux.md §2.9 for scan upload on and off; a character of
// the organisation name that the terminal would interpret is replaced.
func TestLoginSummaryGolden(t *testing.T) {
	got := loginSummary("acme", "app.secruna.com", loginChoices{Guard: "applied", GuardClients: []string{"claude-code"}, ScanUpload: "on"}) +
		"---\n" + loginSummary("acme", "app.secruna.com", loginChoices{Guard: "declined", GuardClients: []string{}, ScanUpload: "off"})
	want, err := os.ReadFile(filepath.Join("testdata", "login_summary.golden"))
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(string(want), got); diff != "" {
		t.Errorf("summary (-golden +got):\n%s", diff)
	}
	if s := loginSummary("ac\u202eme\x1b[2J", "app.secruna.com", loginChoices{ScanUpload: "on"}); strings.ContainsAny(s, "\u202e\x1b") {
		t.Errorf("organisation name not neutralised: %q", s)
	}
}

// TestLoginWizardAppliesThroughPackage: the wizard installs Guard through the apply package and
// passes apply.Apply directly to the installation helper; neither login file calls a shell.
func TestLoginWizardAppliesThroughPackage(t *testing.T) {
	imports := map[string][]string{}
	for _, name := range []string{"login.go", "login_wizard.go"} {
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, spec := range file.Imports {
			path, _ := strconv.Unquote(spec.Path.Value)
			imports[name] = append(imports[name], path)
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(src, []byte(`"/bin/sh"`)) || bytes.Contains(src, []byte(`"sh"`)) || bytes.Contains(src, []byte("exec.Command")) {
			t.Errorf("%s starts a shell", name)
		}
	}
	for name, paths := range imports {
		if slices.Contains(paths, "os/exec") {
			t.Errorf("%s imports os/exec", name)
		}
	}
	if !slices.Contains(imports["login_wizard.go"], "github.com/secruna/secruna/internal/guard/apply") {
		t.Error("login_wizard.go does not use the apply package")
	}
	file, err := parser.ParseFile(token.NewFileSet(), "login_wizard.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	applies, wired := false, false
	ast.Inspect(file, func(n ast.Node) bool {
		if fn, ok := n.(*ast.FuncDecl); ok && fn.Name.Name == "wizardGuardApply" && len(fn.Body.List) == 1 {
			if ret, ok := fn.Body.List[0].(*ast.ReturnStmt); ok && len(ret.Results) == 1 {
				if call, ok := ret.Results[0].(*ast.CallExpr); ok && len(call.Args) == 5 {
					name, named := call.Fun.(*ast.Ident)
					sel, selected := call.Args[4].(*ast.SelectorExpr)
					if named && selected {
						pkg, imported := sel.X.(*ast.Ident)
						wired = name.Name == "wizardGuardApplyWith" && imported && pkg.Name == "apply" && sel.Sel.Name == "Apply"
					}
				}
			}
		}
		if sel, ok := n.(*ast.SelectorExpr); ok {
			if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "apply" && sel.Sel.Name == "Apply" {
				applies = true
			}
		}
		return true
	})
	if !wired {
		t.Error("wizardGuardApply must delegate directly with apply.Apply")
	}
	if !applies {
		t.Error("login_wizard.go does not call apply.Apply")
	}
}

// TestLoginWizardEveryClient: Claude Code, Cursor and Codex on PATH are detected, offered in one question and get
// Guard's hooks through the product's apply step; --guard-clients narrows the installation to the named client.
// The Cursor hook must name a binary called secruna, as an installed one is, so the test runs in a copy of this test
// binary under that name.
func TestLoginWizardEveryClient(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(self) != "secruna" {
		data, err := os.ReadFile(self)
		if err != nil {
			t.Fatal(err)
		}
		bin := filepath.Join(t.TempDir(), "secruna")
		if err := os.WriteFile(bin, data, 0o700); err != nil { //nolint:gosec // G306: an executable under t.TempDir
			t.Fatal(err)
		}
		out, err := exec.CommandContext(t.Context(), bin, "-test.v", "-test.run=^TestLoginWizardEveryClient$").CombinedOutput()
		if err != nil || !bytes.Contains(out, []byte("--- PASS: TestLoginWizardEveryClient/codex_only")) {
			t.Fatalf("as secruna: %v\n%s", err, out)
		}
		return
	}
	all := []string{"claude-code", "codex", "cursor"}
	for _, tc := range []struct {
		name  string
		flags loginFlags
		want  []string
	}{
		{"detected", loginFlags{}, all},
		{"cursor only", loginFlags{guardClients: []string{"cursor"}}, []string{"cursor"}},
		{"codex only", loginFlags{guardClients: []string{"codex"}}, []string{"codex"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newWizardFixture(t, "{code}", "")
			dir := filepath.Dir(fx.home)
			// statusHome names these directories in the environment, and apply requires a named one to exist.
			for _, d := range []string{".codex", ".config"} {
				if err := os.Mkdir(filepath.Join(dir, d), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			for name, version := range map[string]string{"cursor": "3.21.18", "codex": "codex-cli 0.171.0"} {
				path := filepath.Join(dir, "bin", name)
				statusWrite(t, path, []byte("#!/bin/sh\necho '"+version+"'\n"))
				if err := os.Chmod(path, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			tc.flags.origin, tc.flags.label, tc.flags.noTimer, tc.flags.noScanUpload = hostedControl, "laptop-a", true, true
			code, _, errOut := fx.run(t, tc.flags)
			if code != ExitOK || len(fx.term.prompts) != 2 {
				t.Fatalf("exit %d after %d reads\nstderr:\n%s\nterminal:\n%s", code, len(fx.term.prompts), errOut, fx.term.written())
			}
			_, choices := fx.device(t)
			slices.Sort(choices.GuardClients)
			if diff := cmp.Diff(loginChoices{Guard: "applied", GuardClients: tc.want, ScanUpload: "off"}, choices); diff != "" {
				t.Errorf("choices (-want +got):\n%s\nstderr:\n%s", diff, errOut)
			}
			for client, path := range map[string]string{"claude-code": fx.settings, "cursor": filepath.Join(dir, ".cursor", "hooks.json"), "codex": filepath.Join(dir, ".codex", "hooks.json")} {
				if !strings.Contains(fx.term.prompts[1], client) && slices.Contains(tc.want, client) {
					t.Errorf("%s is not offered: %q", client, fx.term.prompts[1])
				}
				raw, err := os.ReadFile(path)
				if err != nil && !errors.Is(err, os.ErrNotExist) {
					t.Fatal(err)
				}
				if got := bytes.Contains(raw, []byte("--client")); got != slices.Contains(tc.want, client) {
					t.Errorf("%s has Guard's hook: %t\n%s", client, got, raw)
				}
			}
		})
	}
}

// TestLoginRefreshKeepsChoices: login --refresh-keys replaces the pinned key set and keeps the wizard's answers; a
// record written before the wizard stays without them.
func TestLoginRefreshKeepsChoices(t *testing.T) {
	for _, recorded := range []bool{true, false} {
		t.Run(strconv.FormatBool(recorded), func(t *testing.T) {
			home := t.TempDir()
			t.Setenv(keychain.EnvStorage, "file")
			device := loginDeviceFixture(t)
			want := loginChoices{Guard: "applied", GuardClients: []string{"cursor"}, ScanUpload: "off"}
			err := controlclient.SaveDevice(t.Context(), home, device)
			if err == nil && recorded {
				err = saveDeviceChoices(device, home, want)
			}
			if err != nil {
				t.Fatal(err)
			}
			key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
			if _, err := keychain.Store(t.Context(), keychain.Options{Home: home, Account: device.DeviceID}, key); err != nil {
				t.Fatal(err)
			}
			rotated := json.RawMessage(strings.Replace(string(device.Keyset), "acme-bundle-1", "acme-bundle-2", 1))
			ops := loginOperations{
				facts: func(context.Context) (string, []controlclient.LoginClient) { return "unknown", nil },
				login: func(_ context.Context, cfg controlclient.LoginConfig) (controlclient.Device, error) {
					d := *cfg.Existing
					d.Keyset = rotated
					return d, nil
				},
				sync:   func(context.Context, []string, io.Writer, io.Writer, Build) int { return ExitOK },
				policy: func(context.Context) string { return "" },
			}
			if code := loginWith(t.Context(), loginFlags{refresh: true}, home, &bytes.Buffer{}, io.Discard, io.Discard, Build{Version: "0.1.0"}, ops); code != ExitOK {
				t.Fatalf("exit %d", code)
			}
			raw, err := os.ReadFile(filepath.Join(home, "control", "device.json"))
			if err != nil {
				t.Fatal(err)
			}
			var got struct {
				Keyset  json.RawMessage `json:"keyset"`
				Choices *loginChoices   `json:"choices"`
			}
			if err := json.Unmarshal(raw, &got); err != nil || !bytes.Contains(got.Keyset, []byte("acme-bundle-2")) {
				t.Fatalf("key set not replaced: %v\n%s", err, raw)
			}
			if !recorded {
				if got.Choices != nil {
					t.Errorf("choices invented: %+v", got.Choices)
				}
				return
			}
			if diff := cmp.Diff(&want, got.Choices); diff != "" {
				t.Errorf("choices (-want +got):\n%s", diff)
			}
		})
	}
}

func TestLoginWizardUserPolicy(t *testing.T) {
	for _, existing := range []bool{false, true} {
		t.Run(strconv.FormatBool(existing), func(t *testing.T) {
			fx := newWizardFixture(t, "{code}")
			path := filepath.Join(fx.home, "policy.yaml")
			original := []byte("version: 1\nname: acme\nmode: enforce\n")
			if existing {
				statusWrite(t, path, original)
			}
			code, _, errOut := fx.run(t, loginFlags{origin: hostedControl, label: "laptop-a", yes: true})
			if code != ExitOK || !fx.guardApplied(t) {
				t.Fatalf("exit %d, Guard applied %t: %s", code, fx.guardApplied(t), errOut)
			}
			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if existing {
				if diff := cmp.Diff(string(original), string(got)); diff != "" {
					t.Errorf("existing policy changed (-want +got):\n%s", diff)
				}
			} else if !bytes.Contains(got, []byte("\nmode: observe\n")) || !bytes.Contains(got, []byte("\nname: baseline\n")) {
				t.Error("new policy must use the baseline template in observe mode")
			}
		})
	}
}

func TestLoginWizardAcceptUploadAfterOptOut(t *testing.T) {
	for _, yes := range []bool{false, true} {
		t.Run(strconv.FormatBool(yes), func(t *testing.T) {
			fx := newWizardFixture(t, "{code}", "")
			store := config.Store{Path: filepath.Join(fx.home, "config.yaml")}
			if err := store.Set(t.Context(), "control.scan_upload", "off"); err != nil {
				t.Fatal(err)
			}
			code, _, errOut := fx.run(t, loginFlags{origin: hostedControl, label: "laptop-a", guard: "skip", noTimer: true, yes: yes})
			if code != ExitOK {
				t.Fatalf("exit %d: %s", code, errOut)
			}
			_, choices := fx.device(t)
			if got := fx.scanUpload(t); got != "on (user)" || choices.ScanUpload != "on" {
				t.Errorf("accepted upload: config %q, choice %q", got, choices.ScanUpload)
			}
			if !strings.Contains(fx.term.written(), "scan results  after every secruna scan") {
				t.Error("missing enabled upload summary")
			}
		})
	}
}

func TestLoginWizardFailurePreservesEnrolment(t *testing.T) {
	for _, decline := range []bool{false, true} {
		t.Run(strconv.FormatBool(decline), func(t *testing.T) {
			fx := newWizardFixture(t, "{code}")
			ops := fx.ops(t)
			ops.guard = func(ctx context.Context, home string, _ []string) error {
				if _, err := controlclient.ReadDevice(ctx, home); err != nil {
					t.Errorf("enrolment must be persisted before Guard: %v", err)
				}
				// A directory at the config path makes the later upload choice write fail.
				return os.Mkdir(filepath.Join(home, "config.yaml"), 0o700)
			}
			var out, errOut bytes.Buffer
			ctx := withCaller(t.Context(), scriptedPerson(fx.term, true), false)
			flags := loginFlags{origin: hostedControl, label: "laptop-a", yes: true, noScanUpload: decline}
			code := runLoginWith(ctx, flags, fx.home, &out, &errOut, Build{Version: "0.1.0"}, ops)
			if code != ExitInternal {
				t.Fatalf("exit %d: %s", code, errOut.String())
			}
			device, err := controlclient.ReadDevice(ctx, fx.home)
			if err != nil || device.OrgName != "acme" {
				t.Errorf("enrolment lost after wizard failure: %v", err)
			}
			if fx.installed {
				t.Error("timer installed after wizard failure")
			}
			requests := len(fx.requests)
			if code := loginWith(ctx, flags, fx.home, fx.term, &out, &errOut, Build{}, ops); code != ExitUsage || len(fx.requests) != requests {
				t.Errorf("retry must refuse duplicate enrolment: exit %d, requests %d -> %d", code, requests, len(fx.requests))
			}
		})
	}
}

func TestLoginWizardPersistFailureStopsSetup(t *testing.T) {
	fx := newWizardFixture(t, "{code}")
	ops := fx.ops(t)
	enrol := ops.login
	ops.login = func(ctx context.Context, cfg controlclient.LoginConfig) (controlclient.Device, error) {
		d, err := enrol(ctx, cfg)
		if err == nil {
			// A directory that holds a file cannot be replaced by the device record.
			record := filepath.Join(fx.home, "control", "device.json")
			if err = os.RemoveAll(record); err == nil {
				err = os.MkdirAll(filepath.Join(record, "occupied"), 0o700)
			}
		}
		return d, err
	}
	guard := false
	ops.guard = func(context.Context, string, []string) error { guard = true; return nil }
	var out, errOut bytes.Buffer
	ctx := withCaller(t.Context(), scriptedPerson(fx.term, true), false)
	code := runLoginWith(ctx, loginFlags{origin: hostedControl, label: "laptop-a", yes: true, noScanUpload: true}, fx.home, &out, &errOut, Build{Version: "0.1.0"}, ops)
	if code != ExitInternal || guard || fx.installed {
		t.Errorf("persist failure: exit %d, Guard %t, timer %t", code, guard, fx.installed)
	}
	if _, err := os.Stat(filepath.Join(fx.home, "config.yaml")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("upload config changed after persist failure: %v", err)
	}
}

func TestLoginWizardApplyBoundary(t *testing.T) {
	fx := newWizardFixture(t, "{code}")
	ops := fx.ops(t)
	called := 0
	refused := errors.New("apply refused")
	ops.guard = func(ctx context.Context, home string, clients []string) error {
		err := wizardGuardApplyWith(ctx, home, clients, Build{Version: "0.1.0"}, func(_ context.Context, opt apply.Options, plans []apply.InstallPlan) (apply.Result, error) {
			called++
			if opt.Home != home || len(plans) != 1 || plans[0].Client != "claude-code" || plans[0].Mode != "observe" || len(plans[0].Files) == 0 {
				t.Errorf("unexpected apply input: home %q, plans %+v", opt.Home, plans)
			}
			return apply.Result{}, refused
		})
		if !errors.Is(err, refused) {
			t.Errorf("apply error not propagated: %v", err)
		}
		return err
	}
	var out, errOut bytes.Buffer
	ctx := withCaller(t.Context(), scriptedPerson(fx.term, true), false)
	code := runLoginWith(ctx, loginFlags{origin: hostedControl, label: "laptop-a", yes: true}, fx.home, &out, &errOut, Build{Version: "0.1.0"}, ops)
	_, choices := fx.device(t)
	if code != ExitOK || called != 1 || choices.Guard != "failed" || fx.guardApplied(t) {
		t.Errorf("apply boundary: exit %d, calls %d, choice %q, installed %t", code, called, choices.Guard, fx.guardApplied(t))
	}
	settings, err := os.ReadFile(fx.settings)
	if err != nil || string(settings) != "{\n  \"model\": \"opus\"\n}\n" {
		t.Errorf("client settings changed without apply: %s (%v)", settings, err)
	}
}

func TestLoginWizardGuardErrorPrivacy(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"path", &os.PathError{Op: "open", Path: "/home/Alice/.claude/settings.json", Err: os.ErrPermission}},
		{"terminal controls", errors.New("\x1b[2J\n{{secret:token:1}}")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newWizardFixture(t, "{code}")
			ops := fx.ops(t)
			ops.guard = func(context.Context, string, []string) error { return tc.err }
			var out, errOut bytes.Buffer
			ctx := withCaller(t.Context(), scriptedPerson(fx.term, true), false)
			code := runLoginWith(ctx, loginFlags{origin: hostedControl, label: "laptop-a", yes: true}, fx.home, &out, &errOut, Build{Version: "0.1.0"}, ops)
			_, choices := fx.device(t)
			if code != ExitOK || choices.Guard != "failed" || fx.guardApplied(t) {
				t.Fatalf("exit %d, Guard choice %q", code, choices.Guard)
			}
			want := "secruna: Guard was not applied; run secruna guard apply later\n"
			if !strings.Contains(errOut.String(), want) || strings.Contains(errOut.String()+out.String()+fx.term.written(), tc.err.Error()) {
				t.Error("Guard failure must give retry guidance without exposing the underlying error")
			}
		})
	}
}

// TestLoginWizardTerminalChild runs inside the real terminal supplied by the external PTY test.
// Only the caller ancestry and environment are replaced; terminal detection and /dev/tty are real.
func TestLoginWizardTerminalChild(t *testing.T) {
	if flag.NArg() != 2 || flag.Arg(0) != "login-terminal-child" {
		return
	}
	scenario := flag.Arg(1)
	fx := newWizardFixture(t)
	in, person := tty.System(os.Stdin, os.Stdout), scriptedPerson(fx.term, true)
	in.Getenv, in.Processes, in.Parent = person.Getenv, person.Processes, person.Parent
	if !in.StdinTerminal || !in.StdoutTerminal {
		t.Fatalf("PTY descriptors: stdin %t, stdout %t", in.StdinTerminal, in.StdoutTerminal)
	}
	terminal, err := in.Open()
	if err != nil {
		t.Fatalf("open controlling terminal: %v", err)
	}
	_ = terminal.Close()
	ctx := withCaller(t.Context(), in, false)
	f := loginFlags{label: "laptop-a"}
	if scenario == "flags" || scenario == "blind yes" {
		f.origin, f.guard, f.noTimer, f.noScanUpload, f.yes = hostedControl, "skip", true, true, true
	}
	ops, browsed := fx.ops(t), ""
	record := ops.browse
	ops.browse = func(ctx context.Context, target string) error { browsed = target; return record(ctx, target) }
	code := runLoginWith(ctx, f, fx.home, os.Stdout, os.Stderr, Build{Version: "0.1.0"}, ops)
	if scenario == "blind yes" {
		if code != ExitUsage || len(fx.requests) != 0 {
			t.Fatalf("unconfirmed login: exit %d, requests %d", code, len(fx.requests))
		}
		if _, err := os.Stat(filepath.Join(fx.home, "control", "device.json")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unconfirmed device record: %v", err)
		}
		return
	}
	if code != ExitOK {
		t.Fatalf("login exit %d", code)
	}
	if want := hostedControl + "/device?user_code=BCDF-GHJK"; browsed != want {
		t.Fatalf("browser target %q, want %q", browsed, want)
	}
	d, choices := fx.device(t)
	wantScan, wantGuard, wantTimer := "on (default)", "applied", true
	if scenario == "no scan" || scenario == "flags" || scenario == "decline all" {
		wantScan = "off (user)"
	}
	if scenario == "flags" || scenario == "decline all" {
		wantGuard, wantTimer = "declined", false
	}
	if d.OrgName != "acme" || d.ControlURL != hostedControl || fx.browsedAt < 0 {
		t.Fatal("enrolment did not confirm the expected organisation and Control")
	}
	if fx.scanUpload(t) != wantScan || choices.ScanUpload != strings.Fields(wantScan)[0] || choices.Guard != wantGuard || fx.guardApplied(t) != (wantGuard == "applied") || fx.installed != wantTimer {
		t.Fatalf("choices %+v, scan %s, timer %t", choices, fx.scanUpload(t), fx.installed)
	}
}

// TestLoginWizardGuardAppliedChainID (INC-20261213-enrol): the guard.applied record the wizard's Guard step
// logs names the chain by the UUIDv7 every other writer uses. A 32-hex chain_id is refused by event-v1 and
// Control, so sync would withhold the record.
func TestLoginWizardGuardAppliedChainID(t *testing.T) {
	fx := newWizardFixture(t)
	err := wizardGuardApplyWith(t.Context(), fx.home, []string{"claude-code"}, Build{Version: "0.1.3"}, func(ctx context.Context, opt apply.Options, plans []apply.InstallPlan) (apply.Result, error) {
		if len(plans) != 1 {
			t.Fatalf("plans: %d", len(plans))
		}
		return apply.Result{}, opt.Log(ctx, event.Applied{
			Clients: []string{"claude-code"}, Scope: "user", ManifestSHA256: "sha256:" + strings.Repeat("0", 64), FilesChanged: 1, PolicyHash: plans[0].PolicyHash,
		})
	})
	if err != nil {
		t.Fatalf("wizard Guard step: %v", err)
	}
	recs, err := eventlog.Read(t.Context(), fx.home, 0, time.Time{})
	if err != nil || len(recs) == 0 {
		t.Fatalf("event log: %d records, %v", len(recs), err)
	}
	want := eventlog.HomeChainID(fx.home)
	for _, r := range recs {
		var rec struct {
			Type    string `json:"type"`
			ChainID string `json:"chain_id"`
		}
		if err := json.Unmarshal(r.Line, &rec); err != nil {
			t.Fatal(err)
		}
		if rec.ChainID != want || !eventlog.ValidChainID(rec.ChainID) {
			t.Errorf("%s: chain_id %q, want %q", rec.Type, rec.ChainID, want)
		}
	}
}

// TestLoginWizardGuardMatchesApply: the wizard's Guard step holds an install to the rules of guard apply. The Cursor
// IDE counts with its own version, not with the one of the CLI; the file that a linked binary resolves to is
// protected too; the manifest records the outcome of the verification; and the policy is compiled into the hook's cache.
func TestLoginWizardGuardMatchesApply(t *testing.T) {
	const cliBuild = "2026.01.28-fd13201"
	for _, tc := range []struct {
		name, ide, cli   string // the versions of the fake cursor and cursor-agent; "" is not installed
		surface, version string // the recorded install; "" is a refusal
	}{
		{name: "ide beside the cli", ide: "3.21.18", cli: cliBuild, surface: "any", version: "3.21.18"},
		{name: "cli alone", cli: cliBuild, surface: "cli", version: cliBuild},
		{name: "old ide beside the cli", ide: "2.9.0", cli: cliBuild},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newWizardFixture(t)
			dir := filepath.Dir(fx.home)
			for _, d := range []string{".codex", ".config"} {
				if err := os.Mkdir(filepath.Join(dir, d), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			program := func(path, body string) {
				statusWrite(t, path, []byte("#!/bin/sh\n"+body+"\n"))
				if err := os.Chmod(path, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			for name, version := range map[string]string{"cursor": tc.ide, "cursor-agent": tc.cli} {
				if version != "" {
					program(filepath.Join(dir, "bin", name), "echo '"+version+"'")
				}
			}
			// Only enforce mode writes the native deny list.
			statusWrite(t, filepath.Join(fx.home, "policy.yaml"), []byte("version: 1\nname: acme\nmode: enforce\n"))
			// The installed binary is a link, as a package manager makes it; what it leads to is not a working Guard.
			program(filepath.Join(dir, "opt", "secruna-1.0"), "exit 3")
			exe := filepath.Join(dir, "links", "secruna")
			if err := os.Mkdir(filepath.Dir(exe), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(dir, "opt", "secruna-1.0"), exe); err != nil {
				t.Fatal(err)
			}
			err := wizardGuardApply(context.WithValue(t.Context(), executableKey{}, exe), fx.home, []string{"claude-code", "cursor"}, Build{Version: "0.1.0"})
			data, readErr := os.ReadFile(filepath.Join(fx.home, "state", "applied.json"))
			if tc.surface == "" {
				if !errors.Is(err, apply.ErrRefused) || !errors.Is(readErr, os.ErrNotExist) {
					t.Fatalf("an unsupported Cursor IDE was not refused: %v, manifest %v", err, readErr)
				}
				return
			}
			if !errors.Is(err, errGuardUnverified) {
				t.Errorf("error %v, want %v", err, errGuardUnverified)
			}
			var m apply.Manifest
			if readErr != nil || json.Unmarshal(data, &m) != nil || len(m.Installs) != 2 {
				t.Fatalf("manifest: %v\n%s", readErr, data)
			}
			for _, in := range m.Installs {
				if in.Client == "cursor" && (in.Surface != tc.surface || in.ClientVersion != tc.version) {
					t.Errorf("recorded surface %q version %q, want %q %q", in.Surface, in.ClientVersion, tc.surface, tc.version)
				}
				if in.Verification.Status != "round_trip_failed" {
					t.Errorf("%s: verification %+v, want round_trip_failed", in.Client, in.Verification)
				}
			}
			settings, err := os.ReadFile(fx.settings)
			if err != nil || !bytes.Contains(settings, []byte("/opt/secruna-1.0")) {
				t.Errorf("the resolved binary is not in the native deny list (%v)", err)
			}
			if _, err := os.Stat(filepath.Join(fx.home, "state", "compiled", "index.json")); err != nil {
				t.Errorf("the policy is not compiled into the cache: %v", err)
			}
		})
	}
}

// TestLoginWizardReportsUnverifiedGuard: an install whose verification did not pass stays applied, and the wizard says
// so with the command that shows the cause instead of the plain success line.
func TestLoginWizardReportsUnverifiedGuard(t *testing.T) {
	fx := newWizardFixture(t, "{code}")
	ops := fx.ops(t)
	ops.guard = func(context.Context, string, []string) error { return errGuardUnverified }
	var out, errOut bytes.Buffer
	ctx := withCaller(t.Context(), scriptedPerson(fx.term, true), false)
	code := runLoginWith(ctx, loginFlags{origin: hostedControl, label: "laptop-a", yes: true}, fx.home, &out, &errOut, Build{Version: "0.1.0"}, ops)
	if _, choices := fx.device(t); code != ExitOK || choices.Guard != "applied" {
		t.Errorf("exit %d, Guard choice %q", code, choices.Guard)
	}
	if !strings.Contains(errOut.String(), "run secruna guard doctor") || strings.Contains(fx.term.written(), "✓ Guard applied") {
		t.Errorf("the failed verification is not reported:\n%s\n%s", errOut.String(), fx.term.written())
	}
}
