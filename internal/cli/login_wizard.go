// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bufio"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/secruna/secruna/internal/config"
	"github.com/secruna/secruna/internal/controlclient"
	"github.com/secruna/secruna/internal/guard/apply"
	"github.com/secruna/secruna/internal/guard/eventlog"
	"github.com/secruna/secruna/internal/platform/paths"
	"github.com/secruna/secruna/internal/scan/versions"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/secrets"
)

// hostedControl is the Control origin that the first wizard step offers.
const hostedControl = "https://app.secruna.com"

// loginChoices are the answers to the wizard steps that follow the enrolment, recorded in
// device.json member choices. Guard is applied, declined, failed or no_clients; ScanUpload is on
// or off. The sync timer answer is device.json member sync_timer.
type loginChoices struct {
	Guard        string   `json:"guard"`
	GuardClients []string `json:"guard_clients"`
	ScanUpload   string   `json:"scan_upload"`
}

// errLoginFlags is the refusal of a flag value; the value itself is not echoed.
var errLoginFlags = errors.New("--guard must be apply or skip, --guard-clients a list of claude-code, cursor, codex, and --control-url an HTTPS origin")

// checkLoginFlags refuses a flag value before the terminal is opened or anything is written.
func checkLoginFlags(f loginFlags) error {
	if f.guard != "" && f.guard != "apply" && f.guard != "skip" || f.origin != "" && !httpsOrigin(f.origin) {
		return errLoginFlags
	}
	for _, c := range f.guardClients {
		if !slices.Contains([]string{"claude-code", "cursor", "codex"}, c) {
			return errLoginFlags
		}
	}
	return nil
}

// httpsOrigin reports whether s, without a trailing slash, is an HTTPS origin: no user, path,
// query or fragment, and an ASCII host.
func httpsOrigin(s string) bool {
	s = strings.TrimSuffix(s, "/")
	u, err := url.Parse(s)
	return err == nil && len(s) <= 2048 && u.Scheme == "https" && u.Host != "" && u.User == nil && u.Path == "" &&
		u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && strings.IndexFunc(u.Host, func(r rune) bool { return r <= ' ' || r > 126 }) < 0
}

// askLine writes prompt to the terminal and reads one line of at most limit bytes.
func askLine(term io.ReadWriter, prompt string, limit int64) (string, error) {
	if _, err := io.WriteString(term, prompt); err != nil {
		return "", err
	}
	line, err := bufio.NewReader(io.LimitReader(term, limit)).ReadString('\n')
	return strings.TrimSpace(line), err
}

// askControl is wizard step 1: Enter keeps the hosted Control; a self-hosted URL must be an HTTPS
// origin. Any other answer is asked again, and after the third login refuses.
func askControl(term io.ReadWriter) (string, error) {
	prompt := "Control [" + hostedControl + "] (hosted; self-hosted: your HTTPS URL): "
	for attempt := range 3 {
		line, err := askLine(term, prompt, 2050)
		switch {
		case err != nil && attempt > 0:
			return "", errLoginFlags
		case err != nil:
			return "", err
		case line == "":
			return hostedControl, nil
		case httpsOrigin(line):
			return strings.TrimSuffix(line, "/"), nil
		}
		prompt = "Not an HTTPS origin such as https://control.example.com.\nControl [" + hostedControl + "]: "
	}
	return "", errLoginFlags
}

// askYes asks a question whose default is yes. Only Enter, y and yes accept; any other answer, a
// closed terminal and a read error decline, so nothing is installed or sent that was not accepted.
func askYes(term io.ReadWriter, question string) bool {
	line, err := askLine(term, question+" [Y/n] ", 66)
	return err == nil && slices.Contains([]string{"", "y", "yes"}, strings.ToLower(line))
}

// loginWizard runs the wizard steps after the browser confirmation (guided enrolment, steps 4 to
// 6): Guard for the detected clients, the sync timer and the upload of scan results. A flag
// answers its step and --yes accepts the default of every step without a flag. It returns the
// choices and whether the timer is wanted; it fails if the scan upload choice cannot be read
// or written, so the summary never reports a choice that did not take effect.
func loginWizard(ctx context.Context, f loginFlags, home string, term io.ReadWriter, errOut io.Writer, org string, ops loginOperations) (loginChoices, bool, error) {
	ask := func(question string) bool { return f.yes || askYes(term, question) }
	c := loginChoices{Guard: "no_clients", GuardClients: slices.Compact(slices.Sorted(slices.Values(f.guardClients))), ScanUpload: "on"}
	// What the organisation enforces, from a verified membership held in home (FR-4.21); none is held before the
	// first sync of a new enrolment, and then the steps ask as usual.
	e := readEnforcement(ctx, home)
	if (len(c.GuardClients) == 0 || e.Guard) && ops.detect != nil {
		var found []string
		for _, d := range ops.detect(ctx) {
			if slices.Contains([]string{"claude-code", "cursor", "codex"}, d.Client) && !slices.Contains(c.GuardClients, d.Client) {
				c.GuardClients = append(c.GuardClients, d.Client)
				found = append(found, d.Client+" "+oneLine(d.Version))
			}
		}
		if len(found) > 0 && f.guard == "" && !f.yes {
			_, _ = fmt.Fprintf(term, "Agent clients found: %s\n", strings.Join(found, ", "))
		}
	}
	if c.GuardClients == nil {
		c.GuardClients = []string{}
	}
	if len(c.GuardClients) > 0 {
		names := strings.Join(c.GuardClients, ", ")
		c.Guard = "declined"
		if e.Guard {
			_, _ = fmt.Fprintf(term, "Guard is required by your organisation %s: installing it for %s (observe mode).\n", e.Org, names)
		}
		if e.Guard || f.guard == "apply" || f.guard == "" && ask("Install Guard for "+names+" (observe mode)?") {
			c.Guard = "applied"
			if err := ops.guard(ctx, home, c.GuardClients); err != nil {
				c.Guard = "failed"
				_, _ = fmt.Fprintf(errOut, "secruna: Guard was not applied (%v); run secruna guard apply later\n", err)
			} else {
				_, _ = fmt.Fprintf(term, "✓ Guard applied (%s).\n", names)
			}
		}
	}
	timer := !f.noTimer && ask("Keep policy and events in sync every 5 minutes?")
	if e.Uploads {
		// Under enforcement the step informs; no choice is asked or written.
		_, _ = fmt.Fprintf(term, "Each scan result from this device is sent to %s: uploads are enforced by your organisation %s.\n", oneLine(org), e.Org)
		return c, timer, nil
	}
	store := config.Store{Path: filepath.Join(home, "config.yaml")}
	if f.noScanUpload || !ask("Send each scan result from this device to "+oneLine(org)+"?") {
		c.ScanUpload = "off"
		if err := store.Set(ctx, "control.scan_upload", "off"); err != nil {
			return c, timer, err
		}
	} else {
		current, err := store.Get(ctx, "control.scan_upload")
		if err != nil {
			return c, timer, err
		}
		// Keep on (default) on a fresh home; replace an earlier opt-out on re-enrolment.
		if current.Value != "on" {
			if err := store.Set(ctx, "control.scan_upload", "on"); err != nil {
				return c, timer, err
			}
		}
	}
	return c, timer, nil
}

// detectAgentClients returns the agent clients on PATH whose version could be read, in the
// order of versions.Programs.
func detectAgentClients(ctx context.Context) []controlclient.LoginClient {
	var found []controlclient.LoginClient
	for _, v := range versions.Detect(ctx, versions.Options{}).Versions {
		found = append(found, controlclient.LoginClient{Client: v.Client, Version: v.Version})
	}
	return found
}

// saveDeviceChoices replaces device.json, which SaveDevice has validated and written, with the
// same record and member choices: loginChoices, or the member that deviceChoices read.
func saveDeviceChoices(d controlclient.Device, home string, choices any) error {
	raw, err := json.Marshal(struct {
		controlclient.Device
		Choices any `json:"choices"`
	}{d, choices})
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(home, "control", "device.json"), raw, 0o600, true)
}

// deviceChoices returns member choices of device.json as it is stored, or nil when the record has none.
func deviceChoices(home string) (json.RawMessage, error) {
	root, err := os.OpenRoot(home)
	if err != nil {
		return nil, err
	}
	raw, err := root.ReadFile("control/device.json")
	_ = root.Close()
	if err != nil || len(raw) > 64<<10 {
		return nil, errors.New("device record unavailable")
	}
	var record struct {
		Choices json.RawMessage `json:"choices"`
	}
	err = json.Unmarshal(raw, &record)
	return record.Choices, err
}

// loginSummary is the summary of ux.md §2.9: what is sent to which organisation and host, what
// stays on the machine, and how to turn each part off. org comes from Control and is shown with
// every character the terminal would interpret replaced.
func loginSummary(org, host string, c loginChoices) string {
	scan := "after every secruna scan: inventory and finding metadata, relative paths"
	if c.ScanUpload != "on" {
		scan = "not sent: control.scan_upload is off (turn on: secruna config set control.scan_upload on)"
	}
	return "What this device sends to " + oneLine(org) + " at " + oneLine(host) + "\n" +
		"  enrolment     device label, OS, Secruna and agent-client versions, public key\n" +
		"  events        one record per Guard decision (action metadata, no file contents)\n" +
		"  device state  policy version, hook status, tamper checks\n" +
		"  approvals     only for actions a rule routes to approvers\n" +
		"  scan results  " + scan + "\n" +
		"Stays on this machine: code, file contents, prompts, model answers, command output, secrets, the private key.\n" +
		"Turn off: secruna config set control.scan_upload off · secruna scan --no-upload · secruna logout\n" +
		"Check any time: secruna status\n"
}

// wizardGuardApply is wizard step 4: guard init with the baseline template in observe mode when
// no user policy exists, then apply.Apply for the clients. The person has passed the caller
// check, typed the confirmation code of login and accepted the step, so apply asks no second code.
func wizardGuardApply(ctx context.Context, home string, clients []string, b Build) error {
	return wizardGuardApplyWith(ctx, home, clients, b, apply.Apply)
}

// wizardGuardApplyWith keeps the package installation boundary injectable for tests.
func wizardGuardApplyWith(ctx context.Context, home string, clients []string, b Build, install func(context.Context, apply.Options, []apply.InstallPlan) (apply.Result, error)) error {
	switch _, err := os.Lstat(filepath.Join(home, "policy.yaml")); {
	case errors.Is(err, fs.ErrNotExist):
		if guardInit(ctx, guardInitOptions{Template: "baseline", Scope: "user", Home: home, Dir: home, Now: time.Now}, io.Discard, io.Discard) >= ExitUsage {
			return errors.New("the baseline policy cannot be written")
		}
	case err != nil:
		return errors.New("the user policy cannot be inspected")
	}
	resolver, err := paths.FromProcess()
	if err != nil {
		return errors.New("no home directory")
	}
	compiled, err := compilePolicy(filepath.Join(home, "policy.yaml"))
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	resolved, rerr := filepath.EvalSymlinks(exe)
	data, derr := os.ReadFile(resolved)
	if err != nil || rerr != nil || derr != nil {
		return errors.New("the running binary cannot be hashed")
	}
	version := cmp.Or(b.Version, "0.0.0-dev")
	opt := apply.Options{
		Home: home, Binary: apply.Binary{Path: exe, ResolvedPath: resolved, SHA256: fmt.Sprintf("sha256:%x", sha256.Sum256(data)), InstallChannel: "unknown"},
		StateHome: home, Version: version, Now: time.Now, NewID: newInstallID, Redact: secrets.Redact,
		Log: func(ctx context.Context, a event.Applied) error {
			return appendGuardEvent(ctx, home, version, time.Now, func(env event.Envelope) (event.Record, error) {
				env.ChainID, env.OS = eventlog.HomeChainID(home), runtime.GOOS
				return event.NewApplied(env, a)
			})
		},
	}
	detected := map[string]string{}
	for _, v := range versions.Detect(ctx, versions.Options{}).Versions {
		detected[v.Client] = v.Version
	}
	plans, err := compileApplyPlans(guardApplyFlags{clients: clients, scope: "user"}, compiled, resolver, applyTarget{goos: runtime.GOOS, stateHome: home, exe: exe}, detected)
	if err != nil {
		return err
	}
	_, err = install(ctx, opt, plans)
	return err
}
