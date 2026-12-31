// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/secruna/secruna/internal/controlclient"
	"github.com/secruna/secruna/internal/guard/compile/runtimecache"
	"github.com/secruna/secruna/internal/guard/doctor"
	"github.com/secruna/secruna/internal/guard/eventlog"
	"github.com/secruna/secruna/internal/guard/hook"
	"github.com/secruna/secruna/internal/guard/selfprotect"
	"github.com/secruna/secruna/internal/platform/fslock"
	"github.com/secruna/secruna/internal/platform/keychain"
	"github.com/secruna/secruna/internal/platform/schedule"
	"github.com/secruna/secruna/internal/platform/tty"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/policy/bundle"
	"github.com/secruna/secruna/pkg/sign"
)

// syncDeps replaces the clock, the jitter, the device key and the transport of secruna sync in tests.
type syncDeps struct {
	now       func() time.Time
	jitter    func() float64
	key       func(context.Context) (ed25519.PrivateKey, error)
	transport controlclient.RoundTripper
}

type syncDepsKey struct{}

func withSyncDeps(ctx context.Context, d syncDeps) context.Context {
	return context.WithValue(ctx, syncDepsKey{}, d)
}

// newSync is secruna sync (guard-runtime §14.4): fetch, verify and apply the membership and the bundle.
func newSync(ctx context.Context, stdout, stderr io.Writer, b Build, code *int) *cobra.Command {
	var reason, home string
	var background, dryRun, show, installTimer bool
	c := &cobra.Command{
		Use:   "sync",
		Short: "Fetch, verify and apply the signed membership and policy bundle from Control",
		Long: "Fetches the membership document and, when due, the policy bundle from Control, verifies both against the\n" +
			"pinned key set and applies them. A document that fails verification is not applied: the held one stays in\n" +
			"force. Exits 0 at once when another sync is running; exits 1 when Control could not be reached or a document\n" +
			"was rejected.\n\n" +
			"Every run that is not ended by another sync also tidies this device, also without a connection: event log\n" +
			"files older than 30 days, expired pending decisions and grants, used grants and records of interactive\n" +
			"Cursor sessions older than 7 days, and trust entries of repositories that no longer exist.\n\n" +
			"With --dry-run --show it prints, as one JSON document, the requests the next sync would send instead of\n" +
			"sending them: {\"requests\":[{\"method\",\"path\",\"body\"}]}. The prediction assumes that Control answers\n" +
			"with the membership and the policy bundle already held. When Control returns a new one, the real sync can\n" +
			"send more: event records projected at a higher upload detail the new membership allows, and the records\n" +
			"it appends on applying a new document or detecting a gap. Queued scan uploads are listed last, with the\n" +
			"body uncompressed; it is sent compressed with gzip.\n\n" +
			"With --install-timer it fetches nothing: it rewrites the five-minute scheduled sync for the secruna binary\n" +
			"that runs now and reloads it, for example after the binary moved. The device key and the enrolment stay.",
		Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			if installTimer {
				if dryRun || show || background {
					_, _ = io.WriteString(stderr, "secruna sync: --install-timer is used alone\n")
					*code = ExitUsage
					return nil
				}
				home := cmp.Or(home, secrunaHome())
				*code = syncInstallTimer(ctx, home, stdout, stderr, func(ctx context.Context) error {
					return schedule.Reinstall(ctx, scheduleConfig(home))
				})
				return nil
			}
			if dryRun != show {
				_, _ = io.WriteString(stderr, "secruna sync: --dry-run and --show are used together\n")
				*code = ExitUsage
				return nil
			}
			if dryRun {
				*code = runSyncDryRun(ctx, cmp.Or(home, secrunaHome()), reason, stdout, stderr, b)
				return nil
			}
			*code = runSync(ctx, cmp.Or(home, secrunaHome()), reason, stdout, stderr, b)
			return nil
		},
	}
	c.Flags().StringVar(&reason, "reason", "manual", "Why the sync runs: hook, session_start, immediate, timer, manual or login")
	c.Flags().StringVar(&home, "home", "", "Secruna home directory (default $SECRUNA_HOME, else ~/.secruna)")
	c.Flags().BoolVar(&background, "background", false, "Run without output, as started by the hook or the scheduled job")
	c.Flags().BoolVar(&dryRun, "dry-run", false, "With --show: send nothing and change nothing")
	c.Flags().BoolVar(&installTimer, "install-timer", false, "Rewrite and reload the scheduled sync for this binary; keeps the device key and enrolment")
	c.Flags().BoolVar(&show, "show", false, "With --dry-run: print the requests the next sync would send while the held documents stay current, as JSON")
	return c
}

// syncInstallTimer is secruna sync --install-timer: the scheduled sync again for the binary that
// runs now, without a new enrolment. Only a persisted "unavailable" changes, to "installed"; a
// declined job stays declined, and a failed reinstall leaves device.json as it was.
func syncInstallTimer(ctx context.Context, home string, stdout, stderr io.Writer, reinstall func(context.Context) error) int {
	if _, err := os.Stat(filepath.Join(home, "control/device.json")); home == "" || errors.Is(err, os.ErrNotExist) {
		_, _ = io.WriteString(stderr, "secruna sync: not enrolled; run secruna login\n")
		return ExitUsage
	}
	device, err := controlclient.ReadDevice(ctx, home)
	if err != nil {
		return loginFailure(stderr)
	}
	if device.SyncTimer == "declined" {
		_, _ = io.WriteString(stderr, "secruna sync: the scheduled sync was declined at login; run logout and login to choose it\n")
		return ExitUsage
	}
	if reinstall(ctx) != nil {
		_, _ = io.WriteString(stderr, "secruna sync: scheduled sync unavailable\n")
		return ExitInternal
	}
	if device.SyncTimer != "installed" && setDeviceTimer(home, "installed") != nil {
		return loginFailure(stderr)
	}
	_, _ = io.WriteString(stdout, "Scheduled sync installed.\n")
	return ExitOK
}

// setDeviceTimer rewrites the sync_timer member of device.json and keeps every other member.
func setDeviceTimer(home, timer string) error {
	root, err := os.OpenRoot(home)
	if err != nil {
		return err
	}
	raw, err := root.ReadFile("control/device.json")
	_ = root.Close()
	if err != nil || len(raw) > 64<<10 {
		return errors.New("device record unavailable")
	}
	var members map[string]json.RawMessage
	if json.Unmarshal(raw, &members) != nil || members == nil {
		return errors.New("device record unavailable")
	}
	members["sync_timer"], _ = json.Marshal(timer)
	if raw, err = json.Marshal(members); err != nil {
		return err
	}
	return writeAtomic(filepath.Join(home, "control", "device.json"), raw, 0o600, true)
}

// runSyncDryRun is secruna sync --dry-run --show: the requests of the next sync on stdout, nothing sent.
func runSyncDryRun(ctx context.Context, home, reason string, stdout, stderr io.Writer, b Build) int {
	cfg, ok := syncConfig(ctx, home, reason, stderr, b)
	if !ok {
		return ExitUsage
	}
	out, err := controlclient.DryRun(ctx, cfg)
	if errors.Is(err, controlclient.ErrNotEnrolled) {
		_, _ = io.WriteString(stderr, "secruna sync: not enrolled; run secruna login\n")
		return ExitFindings
	}
	if err == nil && scanQueueListed(ctx, home, cfg.Now()) {
		out, err = controlclient.ScanQueue{Home: home, Now: cfg.Now}.Preview(ctx, out)
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "secruna sync: %v\n", err)
		return ExitFindings
	}
	_, _ = stdout.Write(out)
	return ExitOK
}

// userIdentity returns the home directory and the user name of the account running this process, as
// the hook reads them; empty values when the account cannot be read (the upload then sends nothing).
func userIdentity() (home, name string) {
	account, err := user.Current()
	if err != nil {
		return "", ""
	}
	return account.HomeDir, account.Username
}

func runSync(ctx context.Context, home, reason string, _, stderr io.Writer, b Build) int {
	cfg, ok := syncConfig(ctx, home, reason, stderr, b)
	if !ok {
		return ExitUsage
	}
	syncErr := controlclient.Sync(ctx, cfg)
	if errors.Is(syncErr, controlclient.ErrNotEnrolled) {
		_, _ = io.WriteString(stderr, "secruna sync: not enrolled; run secruna login\n")
		return ExitFindings
	}
	var queueErr error
	if scanQueueDue(ctx, home, cfg.Now(), syncErr) {
		queueErr = sendScanQueue(ctx, home, cfg) // the queued scan uploads, after the event upload (§14.8)
	}
	err := errors.Join(syncErr, queueErr)
	// Publish the verified stage even after a transport failure: retained policy remains usable offline.
	// A busy sync owns the writer; leave staging to it.
	if !errors.Is(err, controlclient.ErrSyncBusy) {
		perr := stageHeld(ctx, home, cfg.GuardVersion, cmp.Or(b.Version, "0.0.0-dev"), cfg.Now)
		if perr != nil {
			_, _ = io.WriteString(stderr, "secruna sync: the verified policy could not be staged for the hook\n")
			if err == nil {
				return ExitFindings
			}
		}
	}
	if queueErr != nil {
		_, _ = io.WriteString(stderr, "secruna sync: queued scan results were not delivered; they stay queued for the next sync\n")
	}
	switch {
	case syncErr == nil || errors.Is(syncErr, controlclient.ErrSyncBusy):
		if queueErr == nil {
			return ExitOK
		}
	case errors.Is(syncErr, controlclient.ErrRejected):
		_, _ = io.WriteString(stderr, "secruna sync: a fetched document failed verification; the held policy stays in force\n")
	default:
		_, _ = fmt.Fprintf(stderr, "secruna sync: %v\n", syncErr)
	}
	return ExitFindings
}

// scanQueueDue reports whether sync sends the scan queue after controlclient.Sync returned err. The scan
// uploads are requests of their own, so a failed event upload or device-state report does not hold them back;
// another running sync (which owns the queue), a revoked device, or a held membership that cannot be verified or
// is no longer valid does. A device whose membership has not been fetched yet sends, as its event upload does.
func scanQueueDue(ctx context.Context, home string, now time.Time, err error) bool {
	if errors.Is(err, controlclient.ErrSyncBusy) || errors.Is(err, controlclient.ErrRevoked) {
		return false
	}
	held, herr := controlclient.ReadHeld(ctx, home)
	if herr != nil {
		return false
	}
	if held.Membership == nil {
		return true
	}
	until, perr := time.Parse(time.RFC3339Nano, held.Membership.ValidUntil)
	return perr == nil && now.Before(until)
}

// scanQueueListed reports whether the dry run lists the scan queue: when it is due after a sync that succeeds. Held
// documents that cannot be verified are fetched afresh by that sync, which then sends the queue, so it is listed.
func scanQueueListed(ctx context.Context, home string, now time.Time) bool {
	_, err := controlclient.ReadHeld(ctx, home)
	return err != nil || scanQueueDue(ctx, home, now, nil)
}

// syncConfig builds the configuration of a sync run; false after a usage error was written.
func syncConfig(ctx context.Context, home, reason string, stderr io.Writer, b Build) (controlclient.SyncConfig, bool) {
	if home == "" || !slices.Contains([]string{"hook", "session_start", "immediate", "timer", "manual", "login"}, reason) {
		_, _ = io.WriteString(stderr, "secruna sync: no home directory or an unknown --reason\n")
		return controlclient.SyncConfig{}, false
	}
	version := cmp.Or(strings.TrimPrefix(b.Version, "v"), "0.0.0-dev")
	d, _ := ctx.Value(syncDepsKey{}).(syncDeps)
	if d.now == nil {
		d.now, d.jitter = time.Now, func() float64 {
			var b [8]byte
			_, _ = rand.Read(b[:]) // crypto/rand.Read does not fail (Go 1.24)
			return float64(binary.BigEndian.Uint64(b[:])>>11) / (1 << 53)
		}
		d.key = func(ctx context.Context) (ed25519.PrivateKey, error) {
			device, err := controlclient.ReadDevice(ctx, home)
			if err != nil {
				return nil, err
			}
			key, _, err := keychain.Load(ctx, keychain.PurposeSync, keychain.Options{Home: home, Account: device.DeviceID})
			return key, err
		}
	}
	guardVersion, _, _ := strings.Cut(version, "-")
	userHome, userName := userIdentity()
	return controlclient.SyncConfig{
		Home: home, Version: version, OS: runtime.GOOS, Arch: runtime.GOARCH, Reason: reason, GuardVersion: guardVersion,
		UserHome: userHome, UserName: userName,
		Now: d.now, Jitter: d.jitter, Key: d.key, Transport: d.transport, Builtin: mustBuiltin(),
		Log: func(ctx context.Context, build func(event.Envelope) (event.Record, error)) error {
			return appendGuardEvent(ctx, home, version, d.now, build)
		},
		Compile: func(_ context.Context, held controlclient.Held) (string, error) {
			c, err := compileHeld(held, home)
			if err != nil {
				return "", err
			}
			return c.PolicyHash, nil
		},
		FlushLog: func(context.Context) error { return flushNewestLog(home) },
		// A failed part does not change the outcome of the sync, whose documents and upload are done by now.
		Housekeeping: func(ctx context.Context) error {
			if failed := syncHousekeeping(ctx, home, version, d.now); len(failed) > 0 {
				_, _ = fmt.Fprintf(stderr, "secruna sync: local housekeeping not completed: %s\n", strings.Join(failed, ", "))
			}
			return nil
		},
		State: func(ctx context.Context) (controlclient.DeviceState, error) {
			return syncDeviceState(ctx, home, version, d.now)
		},
	}, true
}

// syncDeviceState collects the local report for both sync and its read-only preview (§14.7).
// Tamper checking remains in housekeeping; this snapshot never claims a new tamper check ran.
func syncDeviceState(ctx context.Context, home, version string, now func() time.Time) (controlclient.DeviceState, error) {
	var report controlclient.DeviceState
	device, err := controlclient.ReadDevice(ctx, home)
	if err != nil {
		return report, err
	}
	opts := statusOptionsAt(home, version, now)
	opts.Tamper = nil // the status callback writes events; a preview must remain read-only
	status := doctor.BuildStatus(ctx, opts)
	binary, err := os.Executable()
	if err != nil {
		return report, err
	}
	digest, err := executableDigest(binary)
	if err != nil {
		return report, fmt.Errorf("sync: %w", err)
	}
	report.Schema, report.ReportedAt = "secruna.device-state/v1", now().UTC().Format(time.RFC3339Nano)
	report.SecrunaVersion, report.DeviceLabel = version, device.Label
	report.OS, report.Arch, report.SyncTimer = runtime.GOOS, runtime.GOARCH, deviceTimer(ctx, home)
	report.Binary.SHA256, report.Binary.InstallChannel = digest, "unknown"
	report.Policy.PolicyHash = cmp.Or(status.Policy.PolicyHash, selfprotect.EmptyDigest)
	report.Policy.BundleVersion, report.Policy.BundleFetchedAt = status.Policy.BundleVersion, status.Policy.BundleFetchedAt
	report.Policy.MembershipValidUntil = status.Policy.MembershipValidUntil
	if status.Policy.LastError != nil {
		message := "local policy not assessed"
		report.Policy.LastError, report.Policy.Stale = &message, true
	}
	held, err := controlclient.ReadHeld(ctx, home)
	if err != nil {
		return report, err
	}
	if held.Bundle != nil {
		fetched, parseErr := time.Parse(time.RFC3339Nano, held.BundleFetchedAt)
		report.Policy.Stale = report.Policy.Stale || parseErr != nil || now().Before(fetched)
		if held.Membership != nil && held.Membership.Policy != nil && held.Membership.Policy.MaxAgeHours != nil {
			report.Policy.Stale = report.Policy.Stale || now().Sub(fetched) > time.Duration(*held.Membership.Policy.MaxAgeHours)*time.Hour
		}
	}
	// Uninstalled clients and scan-only clients are not Guard installations. Sending
	// them as removed would make Control misreport a healthy installed client.
	installed := slices.DeleteFunc(status.Clients, func(c doctor.ClientStatus) bool { return !c.Installed })
	clients, err := json.Marshal(installed)
	if err != nil {
		return report, err
	}
	if err := json.Unmarshal(clients, &report.Clients); err != nil {
		return report, err
	}
	report.Tamper.Status = status.Tamper.Status
	if status.Pause != nil {
		report.Pause.Active, report.Pause.Until = true, &status.Pause.Until
	}
	log, err := eventlog.Verify(ctx, home)
	if err != nil {
		return report, err
	}
	report.Log.HeadSeq, report.Log.HeadHash = log.Head.Seq, cmp.Or(log.Head.Hash, selfprotect.EmptyDigest)
	return report, statusStateMembers(ctx, home, &report)
}

// flushNewestLog fsyncs the newest daily file of the event log (guard-runtime §14.4 step 3).
func flushNewestLog(home string) error {
	files, err := filepath.Glob(filepath.Join(home, "events", "*.jsonl"))
	if err != nil || len(files) == 0 {
		return err
	}
	slices.Sort(files)
	f, err := os.OpenFile(files[len(files)-1], os.O_RDWR, 0)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}

// heldPolicy compiles the effective policy of the held, verified bundle; nil without a bundle.
func heldPolicy(ctx context.Context, home string) (*policy.Compiled, controlclient.Held, error) {
	held, err := controlclient.ReadHeld(ctx, home)
	if err != nil || held.Bundle == nil {
		return nil, held, err
	}
	c, err := compileHeld(held, home)
	return c, held, err
}

// compileHeld compiles the documents of the selected stage, in the stage mode, with the user policy when present
// (policy-language C.6).
func compileHeld(held controlclient.Held, home string) (*policy.Compiled, error) {
	sel := held.Stage
	if sel == nil {
		return nil, errors.New("the held bundle has no stage for this device")
	}
	inputs := []policy.Input{{Data: []byte(sel.OrgPolicy.Content), File: sel.OrgPolicy.ID, Layer: policy.LayerOrg}}
	for _, d := range sel.Overlays {
		inputs = append(inputs, policy.Input{Data: []byte(d.Content), File: d.ID, Layer: policy.LayerTeam, Team: d.TeamName})
	}
	user, err := os.ReadFile(filepath.Join(home, "policy.yaml")) //nolint:gosec // G304: the designed policy path.
	switch {
	case err == nil:
		inputs = append(inputs, policy.Input{Data: user, File: "policy.yaml", Layer: policy.LayerUser})
	case !errors.Is(err, os.ErrNotExist):
		return nil, errors.New("the user policy cannot be read")
	}
	if !policy.Validate(inputs, policy.CheckOptions{Builtin: mustBuiltin(), Enrolled: true}).Valid {
		return nil, errors.New("the effective policy does not validate")
	}
	sources := make([]policy.Source, 0, len(inputs))
	digests := map[string]string{}
	for _, in := range inputs {
		doc, err := policy.Parse(in.Data, policy.Options{File: in.File, Layer: in.Layer})
		if err != nil {
			return nil, errors.New("the effective policy does not parse")
		}
		sources = append(sources, policy.Source{Doc: doc, Team: in.Team})
		digests[in.File] = policy.Digest(in.Data)
	}
	c, err := policy.Compile(policy.Merge(sources, policy.MergeOptions{StageMode: policy.Mode(sel.Mode)}), policy.CompileOptions{
		Downgrades: policy.BuiltinDowngrades,
		Engine:     policy.Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1}, Digests: digests,
	})
	if err != nil {
		return nil, fmt.Errorf("the effective policy cannot be compiled: %w", err)
	}
	// The hook fails closed on a policy whose classify entries or classify_scope it cannot apply. Refused
	// here, the documents held before stay in force.
	if _, err := c.ClassifyTable(); err != nil {
		return nil, fmt.Errorf("the effective policy cannot be applied: %w", err)
	}
	userHome, err := os.UserHomeDir()
	if err != nil {
		return nil, errors.New("the user's home directory is unknown")
	}
	if _, err := c.ClassifyScope.ForDevice(action.PathContext{OS: runtime.GOOS, Home: userHome}); err != nil {
		return nil, fmt.Errorf("the effective policy cannot be applied: %w", err)
	}
	return c, nil
}

// stageHeld verifies the held envelopes and hands the selected stage to the hook (§14.4 step 5). Sync has released
// state/sync.lock by now, so another sync can publish and stage at the same time. Reading the envelopes and
// recording the stage are therefore one step under state/stage.lock: the last run to stage reads the newest
// envelopes, and an older bundle never replaces a newer one. The hook does not take this lock.
func stageHeld(ctx context.Context, home, guardVersion, version string, now func() time.Time) (err error) {
	lock, err := fslock.Acquire(ctx, filepath.Join(home, "state", "stage.lock"), fslock.Options{Budget: 30 * time.Second})
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, lock.Release()) }()
	held, err := runtimeHeld(ctx, home, guardVersion)
	if err != nil {
		return err
	}
	return hook.Precompile(ctx, home, version, tty.System(nil, nil).Getenv, now, held)
}

// runtimeHeld verifies the retained envelopes before publishing the digest-only hook handoff (§2.3).
// Expired retained membership still supplies teams (§14.5); fresh membership expiry is checked by Sync.
func runtimeHeld(ctx context.Context, home, version string) (*runtimecache.Held, error) {
	device, err := controlclient.ReadDevice(ctx, home)
	if err != nil {
		return nil, err
	}
	keys, err := sign.LoadKeySet(device.Keyset)
	if err != nil {
		return nil, errors.New("sync: invalid pinned keys")
	}
	identity := bundle.Identity{OrgID: device.OrgID, DeviceID: device.DeviceID, GuardVersion: version, Builtin: mustBuiltin()}
	h := &runtimecache.Held{}
	for _, doc := range []struct{ name, typ string }{
		{"membership.dsse.json", bundle.MembershipPayloadType}, {"bundle.dsse.json", bundle.BundlePayloadType},
	} {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		path := filepath.Join(home, "control", doc.name)
		info, err := os.Stat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !info.Mode().IsRegular() || info.Size() > 2<<20 {
			return nil, errors.New("sync: held envelope unreadable or oversized")
		}
		f, err := os.Open(path) //nolint:gosec // G304: fixed retained envelope paths below the resolved home.
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, errors.New("sync: held envelope unreadable")
		}
		info, statErr := f.Stat()
		if statErr != nil || !info.Mode().IsRegular() {
			_ = f.Close()
			return nil, errors.New("sync: held envelope is not a regular file")
		}
		raw, readErr := io.ReadAll(io.LimitReader(f, (2<<20)+1))
		closeErr := f.Close()
		if readErr != nil || closeErr != nil || len(raw) > 2<<20 {
			return nil, errors.New("sync: held envelope unreadable or oversized")
		}
		res, rejection := bundle.Verify(raw, doc.typ, keys, nil, identity, time.Time{})
		if rejection != "" {
			return nil, errors.New("sync: held envelope not verified")
		}
		if res.Membership != nil {
			h.Membership = policy.Digest(res.Payload)
			for _, team := range res.Membership.Teams {
				identity.TeamIDs = append(identity.TeamIDs, team.ID)
			}
		} else {
			h.Bundle, h.Version, h.Mode = policy.Digest(res.Payload), int(res.Bundle.BundleVersion), policy.Mode(res.Stage.Mode)
			h.Docs = []policy.Input{{Data: []byte(res.Stage.OrgPolicy.Content), File: res.Stage.OrgPolicy.ID, Layer: policy.LayerOrg}}
			for _, d := range res.Stage.Overlays {
				h.Docs = append(h.Docs, policy.Input{Data: []byte(d.Content), File: d.ID, Layer: policy.LayerTeam, Team: d.TeamName})
			}
		}
	}
	if h.Bundle == "" {
		return nil, nil
	}
	return h, nil
}
