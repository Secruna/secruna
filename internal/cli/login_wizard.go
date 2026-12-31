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

// errGuardUnverified reports that Guard is installed but its verification did not pass for every client.
var errGuardUnverified = errors.New("the verification of the applied Guard did not pass")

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
			switch err := ops.guard(ctx, home, c.GuardClients); {
			case errors.Is(err, errGuardUnverified):
				_, _ = fmt.Fprintln(errOut, "secruna: Guard is applied, but its verification did not pass; run secruna guard doctor")
			case err != nil:
				c.Guard = "failed"
				_, _ = fmt.Fprintln(errOut, "secruna: Guard was not applied; run secruna guard apply later")
			default:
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
// It holds the install to the rules of guardApply for user scope; errGuardUnverified leaves it in place.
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
	if path, ok := ctx.Value(executableKey{}).(string); ok && path != "" {
		exe = path
	}
	resolved, rerr := filepath.EvalSymlinks(exe)
	data, derr := os.ReadFile(resolved)
	if err != nil || rerr != nil || derr != nil {
		return errors.New("the running binary cannot be hashed")
	}
	version := cmp.Or(b.Version, "0.0.0-dev")
	unverified, verify := false, verifyWithDoctor(home, time.Now)
	opt := apply.Options{
		Home: home, Binary: apply.Binary{Path: exe, ResolvedPath: resolved, SHA256: fmt.Sprintf("sha256:%x", sha256.Sum256(data)), InstallChannel: "unknown"},
		StateHome: home, Version: version, Now: time.Now, NewID: newInstallID, Redact: secrets.Redact,
		Verify: func(ctx context.Context, p apply.InstallPlan) apply.Verification {
			v := verify(ctx, p)
			unverified = unverified || v.Status != "ok"
			return v
		},
		Log: func(ctx context.Context, a event.Applied) error {
			return appendGuardEvent(ctx, home, version, time.Now, func(env event.Envelope) (event.Record, error) {
				env.ChainID, env.OS = eventlog.HomeChainID(home), runtime.GOOS
				return event.NewApplied(env, a)
			})
		},
	}
	detected := versions.Detect(ctx, versions.Options{})
	clientVersions := detectedApplyClients(detected)
	surface, cursorVersion := cursorInstalled(detected)
	clientVersions["cursor"] = cursorVersion
	target := applyTarget{goos: runtime.GOOS, stateHome: home, exe: exe, resolved: resolved}
	plans, err := compileApplyPlans(guardApplyFlags{clients: clients, scope: "user"}, compiled, resolver, target, clientVersions)
	if err != nil {
		return err
	}
	for i := range plans {
		if plans[i].Client == "cursor" {
			plans[i].Surface = surface
		}
	}
	if _, err = install(ctx, opt, plans); err != nil {
		return err
	}
	// A policy that is not in the cache yet is compiled by the hook at its next call.
	_ = precompile(ctx, home, version)
	if unverified {
		return errGuardUnverified
	}
	return nil
}

// confirmationLink shows the browser confirmation link of origin with the issued code filled in, as text and as a
// QR code, so that a phone can confirm. The link is built from the checked origin and code, not from Control's text.
func confirmationLink(term io.Writer, origin, userCode string) error {
	link := origin + "/device?user_code=" + userCode
	_, err := io.WriteString(term, "Or open this link, on a phone too; it has the code filled in:\n"+link+"\n"+qrText(link))
	return err
}

// qrText renders text as a QR code for a terminal, two modules per character with a quiet zone of four. The colours
// are fixed to black on white, because not every reader accepts the inverted code of a dark theme. It returns ""
// when text does not fit.
func qrText(text string) string {
	m := qrMatrix(text)
	if m == nil {
		return ""
	}
	dark := func(r, c int) bool { return r >= 0 && r < len(m) && c >= 0 && c < len(m) && m[r][c] }
	var b strings.Builder
	for r := -4; r < len(m)+4; r += 2 {
		b.WriteString("\x1b[38;5;16;48;5;231m")
		for c := -4; c < len(m)+4; c++ {
			switch top, bottom := dark(r, c), dark(r+1, c); {
			case top && bottom:
				b.WriteString("█")
			case top:
				b.WriteString("▀")
			case bottom:
				b.WriteString("▄")
			default:
				b.WriteString(" ")
			}
		}
		b.WriteString("\x1b[0m\n")
	}
	return b.String()
}

// qrMatrix encodes text as a QR code (ISO/IEC 18004) in byte mode at error-correction level L with mask 0; true is a
// dark module. It knows versions 3 to 5, which are one block each and hold 106 bytes, and returns nil for more.
func qrMatrix(text string) [][]bool {
	var size, data, ecc int
	switch n := len(text) + 2; { // the mode, the length and the terminator are two bytes
	case n <= 55:
		size, data, ecc = 29, 55, 15
	case n <= 80:
		size, data, ecc = 33, 80, 20
	case n <= 108:
		size, data, ecc = 37, 108, 26
	default:
		return nil
	}

	// The four mode bits shift every later byte by half a byte.
	words, half := make([]byte, 0, data+ecc), byte(4)
	for _, b := range append([]byte{byte(len(text))}, text...) { //nolint:gosec // G115: at most 106, checked above
		words, half = append(words, half<<4|b>>4), b&15
	}
	words = append(words, half<<4)
	for pad := byte(0xec); len(words) < data; pad ^= 0xec ^ 0x11 {
		words = append(words, pad)
	}
	words = append(words, qrCorrection(words, ecc)...)

	m, fixed := make([][]bool, size), make([][]bool, size)
	for i := range m {
		m[i], fixed[i] = make([]bool, size), make([]bool, size)
	}
	set := func(r, c int, dark bool) { m[r][c], fixed[r][c] = dark, true }
	for i := range size { // timing patterns
		set(6, i, i%2 == 0)
		set(i, 6, i%2 == 0)
	}
	// square draws rings around a centre; the rings in light are light.
	square := func(row, col, radius int, light ...int) {
		for r := max(row-radius, 0); r <= min(row+radius, size-1); r++ {
			for c := max(col-radius, 0); c <= min(col+radius, size-1); c++ {
				set(r, c, !slices.Contains(light, max(r-row, row-r, c-col, col-c)))
			}
		}
	}
	square(3, 3, 4, 2, 4) // finder patterns with their separators
	square(3, size-4, 4, 2, 4)
	square(size-4, 3, 4, 2, 4)
	square(size-7, size-7, 2, 1) // alignment pattern
	const format = 0b111011111000100
	for i := range 15 {
		dark := format>>i&1 == 1
		switch {
		case i < 6:
			set(i, 8, dark)
		case i < 8:
			set(i+1, 8, dark)
		case i == 8:
			set(8, 7, dark)
		default:
			set(8, 14-i, dark)
		}
		if i < 8 {
			set(8, size-1-i, dark)
		} else {
			set(size-15+i, 8, dark)
		}
	}
	set(size-8, 8, true)

	// The codewords run in column pairs from the right, up and down in turn, around the fixed modules.
	bit := 0
	for right := size - 1; right > 0; right -= 2 {
		if right == 6 {
			right--
		}
		for i := range size {
			r := i
			if (right+1)&2 == 0 {
				r = size - 1 - i
			}
			for _, c := range []int{right, right - 1} {
				if fixed[r][c] {
					continue
				}
				one := bit < 8*len(words) && words[bit/8]>>(7-bit%8)&1 == 1
				m[r][c] = one != ((r+c)%2 == 0)
				bit++
			}
		}
	}
	return m
}

// qrCorrection returns the n Reed-Solomon codewords of data over GF(256) with the polynomial 0x11d.
func qrCorrection(data []byte, n int) []byte {
	mul := func(a, b byte) byte {
		var p byte
		for ; b > 0; b >>= 1 {
			if b&1 == 1 {
				p ^= a
			}
			carry := a >> 7
			a = a<<1 ^ carry*0x1d
		}
		return p
	}
	// The generator is the product of (x - 2^i) for i below n, without its leading 1.
	generator, root := make([]byte, n+1), byte(1)
	generator[n-1] = 1
	for range n {
		for i := range n {
			generator[i] = mul(generator[i], root) ^ generator[i+1]
		}
		root = mul(root, 2)
	}
	rest := make([]byte, n+1)
	for _, b := range data {
		factor := b ^ rest[0]
		for i := range n {
			rest[i] = rest[i+1] ^ mul(generator[i], factor)
		}
	}
	return rest[:n]
}
