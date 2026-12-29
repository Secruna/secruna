// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/secruna/secruna/internal/controlclient"
	"github.com/secruna/secruna/internal/guard/doctor"
	"github.com/secruna/secruna/internal/managed"
	"github.com/secruna/secruna/internal/platform/keychain"
	"github.com/secruna/secruna/internal/platform/schedule"
	"github.com/secruna/secruna/pkg/event"
	"github.com/spf13/cobra"
)

type loginFlags struct {
	origin, label, guard string
	guardClients         []string
	refresh, noTimer     bool
	noScanUpload, yes    bool
	managed, ifNeeded    bool
	workload             workloadFlags
}

func newLogin(ctx context.Context, out, errOut io.Writer, b Build, code *int) *cobra.Command {
	var flags loginFlags
	c := &cobra.Command{Use: "login", Short: "Enrol this device with Control", Args: cobra.NoArgs, RunE: func(*cobra.Command, []string) error {
		if flags.workload.identity != "" {
			flags.workload.origin = flags.origin
			*code = runWorkloadLogin(ctx, flags, out, errOut, b)
			return nil
		}
		if flags.managed {
			*code = runManagedLogin(ctx, flags, out, errOut, b, loginProductOperations(b))
			return nil
		}
		*code = runLogin(ctx, flags, out, errOut, b)
		return nil
	}}
	addWorkloadFlags(c, &flags.workload)
	c.Long = "On an interactive terminal, login asks for the Control, the device label, the browser confirmation, whether to\n" +
		"install Guard for the detected agent clients, keep the five-minute sync and send scan results, then shows what is\n" +
		"sent where and how to turn it off. Each question has a flag; --yes accepts the defaults of the last three. Neither\n" +
		"skips the typed code or the browser confirmation."
	c.Flags().StringVar(&flags.origin, "control-url", "", "Control HTTPS origin (asked on the terminal; default "+hostedControl+")")
	c.Flags().StringVar(&flags.label, "label", "", "Device label (defaults to the host name)")
	c.Flags().BoolVar(&flags.refresh, "refresh-keys", false, "Confirm this device in the browser and replace its pinned key set")
	c.Flags().BoolVar(&flags.noTimer, "no-timer", false, "Decline the optional five-minute sync job")
	c.Flags().StringVar(&flags.guard, "guard", "", "apply or skip: install Guard for the detected agent clients (default: ask)")
	c.Flags().StringSliceVar(&flags.guardClients, "guard-clients", nil, "Clients to install Guard for in place of the detected ones (claude-code, cursor, codex)")
	c.Flags().BoolVar(&flags.noScanUpload, "no-scan-upload", false, "Do not send scan results from this device (writes control.scan_upload: off)")
	c.Flags().BoolVar(&flags.yes, "yes", false, "Accept the defaults of the Guard, sync and scan-result questions; the typed code and the browser confirmation stay")
	c.Flags().BoolVar(&flags.managed, "managed", false, "Enrol without a prompt from the managed configuration your IT department deployed (owned by root or Administrators)")
	c.Flags().BoolVar(&flags.ifNeeded, "if-needed", false, "With --managed: exit 0 without contacting Control when this device is already enrolled")
	return c
}

func loginTerminal(ctx context.Context, out, errOut io.Writer) (io.ReadWriteCloser, error) {
	term, _, err := personAt(ctx, false, callerOf(ctx, out))
	if err == nil && !confirmCode(ctx, term, nil) {
		_ = term.Close()
		err = errors.New("typed confirmation refused")
	}
	if err != nil {
		_, _ = fmt.Fprintln(errOut, "secruna: must be run by a person in an interactive terminal with typed confirmation")
		return nil, err
	}
	return term, nil
}

type loginOperations struct {
	newKey  func() (ed25519.PrivateKey, error)
	login   func(context.Context, controlclient.LoginConfig) (controlclient.Device, error)
	install func(context.Context, string) error
	sync    func(context.Context, []string, io.Writer, io.Writer, Build) int
	// facts returns the OS version and the detected clients sent at enrolment.
	facts  func(context.Context) (string, []controlclient.LoginClient)
	browse func(context.Context, string) error
	// policy names the Control policy in force after the foreground sync, or "".
	policy func(context.Context) string
	// guard installs Guard for the clients (wizard step 4).
	guard func(context.Context, string, []string) error
	// detect returns the agent clients found on this machine for step 4; nil finds none.
	detect func(context.Context) []controlclient.LoginClient
	// release withdraws a device that Control enrolled but this machine cannot keep; nil withdraws nothing.
	release func(context.Context, string, controlclient.Device, ed25519.PrivateKey) error
	// backend is the operating-system key store; nil is the store of this platform.
	backend keychain.Backend
}

func runLogin(ctx context.Context, f loginFlags, out, errOut io.Writer, b Build) int {
	return runLoginWith(ctx, f, secrunaHome(), out, errOut, b, loginProductOperations(b))
}

// loginProductOperations are the operations of login with the product's clients, keychain and scheduler.
func loginProductOperations(b Build) loginOperations {
	return loginOperations{
		newKey:  func() (ed25519.PrivateKey, error) { _, key, err := ed25519.GenerateKey(rand.Reader); return key, err },
		login:   controlclient.Login,
		install: func(ctx context.Context, home string) error { return schedule.Install(ctx, scheduleConfig(home)) },
		sync:    Run,
		facts: func(ctx context.Context) (string, []controlclient.LoginClient) {
			return hostFacts(ctx, secrunaHome(), b)
		},
		browse: openBrowser,
		policy: func(ctx context.Context) string {
			if p := statusPolicy(ctx, secrunaHome()); p.LastError == nil && p.Source == "control" {
				return p.Name
			}
			return ""
		},
		detect: detectAgentClients,
		guard: func(ctx context.Context, home string, clients []string) error {
			return wizardGuardApply(ctx, home, clients, b)
		},
		release: func(ctx context.Context, home string, d controlclient.Device, key ed25519.PrivateKey) error {
			return abandonDevice(ctx, home, d, key, b, nil)
		},
	}
}

// runLoginWith refuses a flag value or an opt-out that IT locked, then runs the caller check and the typed code, then login.
func runLoginWith(ctx context.Context, f loginFlags, home string, out, errOut io.Writer, b Build, ops loginOperations) int {
	if f.ifNeeded {
		_, _ = fmt.Fprintln(errOut, "secruna login: --if-needed requires --managed")
		return ExitUsage
	}
	if err := checkLoginFlags(f); err != nil {
		_, _ = fmt.Fprintf(errOut, "secruna login: %v\n", err)
		return ExitUsage
	}
	m := loadManaged(ctx)
	if text := lockedOptOut(m, f); text != "" {
		_, _ = fmt.Fprintf(errOut, "secruna login: %s\n", text)
		return ExitUsage
	}
	if m.State == managed.StateTrusted {
		if f.origin != "" && strings.TrimSuffix(f.origin, "/") != m.Config.ControlURL {
			_, _ = fmt.Fprintln(errOut, "secruna login: --control-url differs from the Control set by your IT department")
			return ExitUsage
		}
		f.origin = m.Config.ControlURL
	}
	term, err := loginTerminal(ctx, out, errOut)
	if err != nil {
		return ExitUsage
	}
	defer func() { _ = term.Close() }()
	return loginWith(ctx, f, home, term, out, errOut, b, ops)
}

func openBrowser(ctx context.Context, target string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	command, err := loginBrowserCommand(ctx, runtime.GOOS, target)
	if err != nil {
		return err
	}
	_ = command.Run()
	return nil
}

func loginWith(ctx context.Context, f loginFlags, home string, term io.ReadWriter, out, errOut io.Writer, b Build, ops loginOperations) int {
	var err error
	if home == "" {
		return ExitUsage
	}
	if _, err = os.Stat(filepath.Join(home, "control/device.json")); err == nil && !f.refresh {
		_, _ = fmt.Fprintln(errOut, "secruna: already enrolled; use logout or --refresh-keys")
		return ExitUsage
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return ExitInternal
	}
	cfg := controlclient.LoginConfig{Home: home, Origin: strings.TrimSuffix(f.origin, "/"), Label: f.label, OS: runtime.GOOS, Arch: runtime.GOARCH, Version: strings.TrimPrefix(b.Version, "v"), Now: time.Now, Wait: loginWait}
	cfg.OSVersion, cfg.Clients = ops.facts(ctx)
	options := keychain.Options{Home: home, Account: keychain.AccountPending, Warn: errOut, Backend: ops.backend}
	var storage keychain.Storage
	var kept json.RawMessage // the recorded wizard answers, which a refresh keeps
	if f.refresh {
		existing, e := controlclient.ReadDevice(ctx, home)
		if e != nil {
			return loginFailure(errOut)
		}
		if kept, e = deviceChoices(home); e != nil {
			return loginFailure(errOut)
		}
		if f.origin != "" && cfg.Origin != existing.ControlURL {
			return loginFailure(errOut)
		}
		cfg.Existing = &existing
		cfg.Origin = existing.ControlURL
		cfg.Label = existing.Label
		options.Account = existing.DeviceID
		cfg.Key, storage, err = keychain.Load(ctx, keychain.PurposeSync, options)
	} else {
		if cfg.Origin == "" {
			if cfg.Origin, err = askControl(term); errors.Is(err, errLoginFlags) {
				_, _ = fmt.Fprintf(errOut, "secruna login: %v\n", err)
				return ExitUsage
			} else if err != nil {
				return loginFailure(errOut)
			}
		}
		if cfg.Label == "" {
			name, e := os.Hostname()
			if e != nil {
				return loginFailure(errOut)
			}
			host := hostLabel(name)
			_, _ = fmt.Fprintf(term, "Device label [%s]: ", host)
			line, e := bufio.NewReader(io.LimitReader(term, 66)).ReadString('\n')
			if e != nil {
				return loginFailure(errOut)
			}
			cfg.Label = strings.TrimSpace(line)
			if cfg.Label == "" {
				cfg.Label = host
			}
		}
		cfg.Key, err = ops.newKey()
		if err == nil {
			storage, err = keychain.Store(ctx, options, cfg.Key)
		}
	}
	if err != nil {
		return loginFailure(errOut)
	}
	cfg.KeyStorage = string(storage)
	cfg.Show = func(ctx context.Context, c controlclient.Challenge, fingerprint string) error {
		minutes, unit := (c.ExpiresIn+59)/60, "minutes"
		if minutes == 1 {
			unit = "minute"
		}
		_, err := fmt.Fprintf(out, "Open %s and enter code  %s   (expires in %d %s)\nKey fingerprint: %s\n", c.VerificationURI, c.UserCode, minutes, unit, fingerprint)
		if err != nil {
			return err
		}
		if err = confirmationLink(term, cfg.Origin, c.UserCode); err != nil {
			return err
		}
		return ops.browse(ctx, c.VerificationURIComplete)
	}
	device, err := ops.login(ctx, cfg)
	if err != nil {
		if !f.refresh {
			_ = keychain.Delete(context.WithoutCancel(ctx), options)
		}
		return loginFailure(errOut)
	}
	pending := options
	if !f.refresh {
		options.Account = device.DeviceID
		if storage == keychain.StorageOS {
			// The pending key stays until the device record is written, so no moment is without a stored key.
			if storage, err = keychain.Store(ctx, options, cfg.Key); err != nil {
				return abandonLogin(ctx, home, options, device, cfg.Key, errOut, ops)
			}
			device.KeyStorage = string(storage)
		}
		// Keep the enrolment recoverable even if a later setup step fails.
		device.SyncTimer = "declined"
	}
	if controlclient.SaveDevice(ctx, home, device) != nil {
		if !f.refresh {
			return abandonLogin(ctx, home, options, device, cfg.Key, errOut, ops)
		}
		return loginFailure(errOut)
	}
	// Delete also clears the key file, which holds the key after a fallback; then only logout removes the pending copy.
	if !f.refresh && storage == keychain.StorageOS && keychain.Delete(ctx, pending) != nil {
		_, _ = fmt.Fprintln(errOut, "secruna: the temporary copy of the device key was not removed; secruna logout removes it")
	}
	if kept != nil && saveDeviceChoices(device, home, kept) != nil {
		return loginFailure(errOut)
	}
	var choices loginChoices
	if !f.refresh {
		var timer bool
		if choices, timer, err = loginWizard(ctx, f, home, term, errOut, device.OrgName, ops); err != nil {
			return loginFailure(errOut)
		}
		device.SyncTimer = "declined"
		if timer {
			device.SyncTimer = "installed"
			if ops.install(ctx, home) != nil {
				device.SyncTimer = "unavailable"
				_, _ = fmt.Fprintln(errOut, "secruna: scheduled sync unavailable")
			}
		}
	}
	if !f.refresh && saveDeviceChoices(device, home, choices) != nil {
		return loginFailure(errOut)
	}
	if !f.refresh {
		host := device.ControlURL
		if u, e := url.Parse(host); e == nil {
			host = u.Host
		}
		_, _ = io.WriteString(term, "\n"+loginSummary(device.OrgName, host, choices)+"\n")
	}
	synced := ops.sync(ctx, []string{"sync", "--reason", "login"}, out, errOut, b) == ExitOK
	line := fmt.Sprintf("✓ Enrolled as %s on %s (organisation %s).", device.User, device.Label, device.OrgName)
	if name := ops.policy(ctx); synced && name != "" {
		line += " Policy " + name + " fetched."
	}
	_, _ = fmt.Fprintln(out, line)
	if !synced {
		_, _ = fmt.Fprintln(errOut, "secruna: enrolled; initial sync did not complete")
		return ExitFindings
	}
	_, _ = fmt.Fprintln(term, "To send your first Guard event, run a tool call in a client with Guard applied.")
	return ExitOK
}

// abandonLogin ends a login whose device Control enrolled but whose key or record this machine could not store. The
// key in memory is the last one that can sign for the device, so the device is withdrawn first.
func abandonLogin(ctx context.Context, home string, options keychain.Options, d controlclient.Device, key ed25519.PrivateKey, errOut io.Writer, ops loginOperations) int {
	if ops.release != nil && ops.release(ctx, home, d, key) == nil {
		_, _ = fmt.Fprintln(errOut, "secruna: this machine could not store the device; its enrolment was withdrawn in Control")
	} else {
		_, _ = fmt.Fprintf(errOut, "secruna: this machine could not store the device and its enrolment was not withdrawn; ask an Admin to revoke device %s\n", d.DeviceID)
	}
	_ = deleteDeviceKeys(context.WithoutCancel(ctx), options)
	return loginFailure(errOut)
}

// abandonDevice reports the logout of d to Control, signed with key. The client signs only for the device of
// control/device.json, so the record exists for the length of the request.
func abandonDevice(ctx context.Context, home string, d controlclient.Device, key ed25519.PrivateKey, b Build, transport controlclient.RoundTripper) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	d.SyncTimer = "declined"
	version := strings.TrimPrefix(b.Version, "v")
	if err := controlclient.SaveDevice(ctx, home, d); err != nil {
		return err
	}
	defer func() { _ = os.Remove(filepath.Join(home, "control/device.json")) }()
	client, err := controlclient.New(ctx, controlclient.Config{
		Home: home, Origin: d.ControlURL, DeviceID: d.DeviceID, Version: version, OS: runtime.GOOS, Arch: runtime.GOARCH,
		Now: time.Now, Key: func(context.Context) (ed25519.PrivateKey, error) { return key, nil }, Transport: transport,
	})
	if err != nil {
		return err
	}
	// The sync report, not logoutState: a new machine often has no local policy, which logoutState refuses.
	state, err := syncDeviceState(ctx, home, version, time.Now)
	if err != nil {
		return err
	}
	state.Logout = true
	_, err = client.Send(ctx, "POST", "/v1/device/state", state, "")
	return err
}

// deleteDeviceKeys removes the key of the device and a pending copy that login could not remove.
func deleteDeviceKeys(ctx context.Context, options keychain.Options) error {
	pending := options
	pending.Account = keychain.AccountPending
	return errors.Join(keychain.Delete(ctx, options), keychain.Delete(ctx, pending))
}

// approvalIDMatches reports whether id has the wire form of an approval request id; a value read from
// a local file becomes a path segment of a signed request only when it matches. The pattern compiles
// at the call, not at initialisation (guard-runtime §2.1 rule 3); login calls it once.
func approvalIDMatches(id string) bool {
	return regexp.MustCompile(`^apr_[0-7][0-9a-hjkmnp-tv-z]{25}$`).MatchString(id)
}

// hostFacts reads the OS version and the installed clients whose version is known.
func hostFacts(ctx context.Context, home string, b Build) (string, []controlclient.LoginClient) {
	clients := []controlclient.LoginClient{}
	if home != "" {
		for _, c := range doctor.BuildStatus(ctx, statusOptions(home, b.Version)).Clients {
			if c.Installed && c.Version != "" && len(clients) < 16 {
				clients = append(clients, controlclient.LoginClient{Client: c.Client, Version: c.Version})
			}
		}
	}
	return parseOSVersion(runtime.GOOS, readOSRelease(runtime.GOOS)), clients
}

func readOSRelease(goos string) []byte {
	var f *os.File
	var err error
	switch goos {
	case "linux":
		f, err = os.Open("/etc/os-release")
	case "darwin":
		f, err = os.Open("/System/Library/CoreServices/SystemVersion.plist")
	case "windows":
		return windowsVersion()
	default:
		return nil
	}
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(f, 64<<10))
	return raw
}

// parseOSVersion returns VERSION_ID of os-release, ProductVersion of macOS or the Windows version, or "unknown". Its
// patterns compile at the call, not at initialisation (guard-runtime §2.1 rule 3).
func parseOSVersion(goos string, raw []byte) string {
	version := ""
	switch goos {
	case "linux":
		for _, line := range strings.Split(string(raw), "\n") {
			if value, ok := strings.CutPrefix(line, "VERSION_ID="); ok {
				version = strings.Trim(strings.TrimSpace(value), `"'`)
			}
		}
	case "darwin":
		if m := regexp.MustCompile(`<key>ProductVersion</key>\s*<string>([^<]{0,64})</string>`).FindSubmatch(raw); m != nil {
			version = string(m[1])
		}
	case "windows":
		version = string(raw)
	}
	if !regexp.MustCompile(`^[0-9A-Za-z._-]{1,64}$`).MatchString(version) {
		return "unknown"
	}
	return version
}

func loginWait(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// hostLabel is the default device label offered for a host name. Control takes 1 to 64 letters, digits, spaces,
// dots, underscores and hyphens, and a host name can be longer (hosted macOS runners use 67 characters), so the name
// is cut and cleaned the way a managed {hostname} label is.
func hostLabel(name string) string {
	return managed.Config{}.Label(name, "")
}

func loginFailure(out io.Writer) int {
	_, _ = fmt.Fprintln(out, "secruna: device operation failed")
	return ExitInternal
}

func scheduleConfig(home string) schedule.Config {
	userHome, _ := os.UserHomeDir()
	binary, _ := os.Executable()
	home, _ = filepath.Abs(home)
	return schedule.Config{OS: runtime.GOOS, UserHome: userHome, Home: home, Binary: binary, UID: strconv.Itoa(os.Getuid()), Run: func(ctx context.Context, name string, args ...string) error {
		command, err := loginScheduleCommand(ctx, name, args...)
		if err != nil {
			return err
		}
		return command.Run()
	}}
}

func newLogout(ctx context.Context, out, errOut io.Writer, b Build, code *int) *cobra.Command {
	return &cobra.Command{Use: "logout", Short: "Disconnect this device from Control", Args: cobra.NoArgs, RunE: func(*cobra.Command, []string) error {
		*code = runLogoutWith(ctx, secrunaHome(), out, errOut, logoutDeps{
			managed: loadManaged, terminal: loginTerminal,
			logout: func(ctx context.Context, home string) error { return logout(ctx, home, b) },
		})
		return nil
	}}
}

func logout(ctx context.Context, home string, b Build) error {
	d, err := controlclient.ReadDevice(ctx, home)
	if err != nil {
		return err
	}
	options := keychain.Options{Home: home, Account: d.DeviceID}
	cfg := controlclient.Config{Home: home, Origin: d.ControlURL, DeviceID: d.DeviceID, Version: strings.TrimPrefix(b.Version, "v"), OS: runtime.GOOS, Arch: runtime.GOARCH, Now: time.Now, Key: func(ctx context.Context) (ed25519.PrivateKey, error) {
		key, _, err := keychain.Load(ctx, keychain.PurposeLogout, options)
		return key, err
	}}
	client, err := controlclient.New(ctx, cfg)
	if err != nil {
		return err
	}
	return logoutWith(ctx, home, d, logoutOperations{
		send: func(ctx context.Context, path string, body controlclient.Request) error {
			_, err := client.Send(ctx, "POST", path, body, "")
			return err
		},
		state:       func(ctx context.Context) (controlclient.DeviceState, error) { return logoutState(ctx, home, b, d) },
		removeTimer: func(ctx context.Context) error { return schedule.Remove(ctx, scheduleConfig(home)) },
		deleteKey:   func(ctx context.Context) error { return deleteDeviceKeys(ctx, options) },
		record: func(ctx context.Context, update event.PolicyUpdate) error {
			return appendGuardEvent(ctx, home, b.Version, time.Now, func(env event.Envelope) (event.Record, error) { return event.NewPolicyUpdated(env, update) })
		},
	})
}

type logoutOperations struct {
	send        func(context.Context, string, controlclient.Request) error
	state       func(context.Context) (controlclient.DeviceState, error)
	removeTimer func(context.Context) error
	deleteKey   func(context.Context) error
	record      func(context.Context, event.PolicyUpdate) error
}

func logoutWith(ctx context.Context, home string, d controlclient.Device, ops logoutOperations) error {
	root, err := os.OpenRoot(home)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	// Only remote approval identifiers are read, never action content.
	dir, err := root.Open("state/approvals")
	if err == nil {
		entries, e := dir.ReadDir(1025)
		_ = dir.Close()
		if e != nil && e != io.EOF {
			return e
		}
		if len(entries) > 1024 {
			return errors.New("approval count exceeds limit")
		}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
				continue
			}
			file, e := root.Open("state/approvals/" + entry.Name())
			if e != nil {
				return e
			}
			raw, e := io.ReadAll(io.LimitReader(file, (64<<10)+1))
			_ = file.Close()
			if e != nil || len(raw) > 64<<10 {
				return errors.New("approval unreadable")
			}
			var pending struct {
				RequestID string `json:"request_id"`
			}
			if json.Unmarshal(raw, &pending) != nil || !approvalIDMatches(pending.RequestID) || pending.RequestID == "apr_00000000000000000000000000" {
				return errors.New("approval identifier unavailable")
			}
			if e = ops.send(ctx, "/v1/device/approvals/"+pending.RequestID+"/cancel", controlclient.ApprovalCancel{Reason: "device_logout"}); e != nil {
				return e
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	state, err := ops.state(ctx)
	if err != nil {
		return err
	}
	// Remove the timer before remote revocation: a scheduler failure must leave
	// credentials valid so the person can fix the job and retry logout.
	if d.SyncTimer == "installed" {
		if err = ops.removeTimer(ctx); err != nil {
			return err
		}
	}
	if err = ops.send(ctx, "/v1/device/state", state); err != nil {
		return err
	}
	if err = ops.deleteKey(ctx); err != nil {
		return err
	}

	for _, path := range []string{"control/device.json", "control/bundle.json", "control/membership.json"} {
		if err = root.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	policy := statusPolicy(ctx, home)
	if policy.LastError != nil {
		return errors.New("local policy unavailable after logout")
	}
	return ops.record(ctx, event.PolicyUpdate{PolicyHash: policy.PolicyHash, PreviousPolicyHash: state.Policy.PolicyHash, Source: "local"})
}

func runWorkloadLogin(ctx context.Context, f loginFlags, out, errOut io.Writer, b Build) int {
	if f.managed || f.ifNeeded || f.refresh || f.label != "" || f.guard != "" || len(f.guardClients) > 0 || f.noTimer || f.noScanUpload || f.yes {
		_, _ = fmt.Fprintln(errOut, "secruna login: workload identity excludes interactive and managed login flags")
		return ExitUsage
	}
	cfg := workloadConfig(ctx, f.workload, b)
	if err := cfg.Validate(); err != nil {
		_, _ = fmt.Fprintln(errOut, err)
		return ExitUsage
	}
	session, err := controlclient.EnrolWorkload(ctx, cfg)
	if err != nil {
		return loginFailure(errOut)
	}
	defer session.Close()
	_, _ = fmt.Fprintln(out, "CI enrolment check succeeded. Credentials disappear when this process exits; each scan must supply --upload --workload-identity and enrol afresh.")
	return ExitOK
}
